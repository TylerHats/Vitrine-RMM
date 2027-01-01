import React, { useState, useEffect, useRef, useMemo, useCallback } from 'react';
import { Send, ImagePlus, Paperclip, FileText, Download, X, Trash2, History, Lock } from 'lucide-react';
import type { ChatArchiveDetail, ChatArchiveSummary, ChatMessage, ChatTypingPreview } from '../../types/index.js';
import {
  clearDeviceChat,
  fetchChatWindowStatus,
  fetchDeviceChatArchiveDetail,
  fetchDeviceChatArchives,
  fetchWsTicket,
  getChatAttachmentUrl,
  sendChatTyping,
  uploadChatAttachment
} from '../../services/api.js';

interface ChatTabProps {
  deviceId?: string;
  currentUserName?: string;
  chatMessages: ChatMessage[];
  chatInput: string;
  onChangeChatInput: (val: string) => void;
  sendingChat: boolean;
  canMutate: boolean;
  chatError: string | null;
  onSendChat: (e: React.FormEvent) => void;
  onMessageAppended?: (msg: ChatMessage) => void;
  onRefreshMessages?: () => void;
  userTypingPreview?: ChatTypingPreview | null;
}

function formatChatBytes(bytes?: number | null): string {
  if (!bytes || !Number.isFinite(bytes) || bytes <= 0) return '';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function isImageAttachment(msg: ChatMessage): boolean {
  if (msg.attachment_kind === 'image' || msg.attachment_kind === 'screenshot') return true;
  if (msg.attachment_mime && msg.attachment_mime.toLowerCase().startsWith('image/')) return true;
  if (msg.attachment_name && /\.(png|jpe?g|gif|webp|bmp)$/i.test(msg.attachment_name)) return true;
  return false;
}

const SAFE_CHAT_ATTACHMENT_PATH_RE = /^\/api\/devices\/[A-Za-z0-9._%-]+\/chat\/attachments\/[A-Za-z0-9._%-]+(?:\?[^#\s]*)?$/;
const SAFE_BLOB_URL_RE = /^blob:https?:\/\/[^\s]+$/i;

function sanitizeChatAttachmentUrl(raw?: string | null, fallback?: string | null): string | null {
  for (const cand of [raw, fallback]) {
    const trimmed = String(cand || '').trim();
    if (SAFE_CHAT_ATTACHMENT_PATH_RE.test(trimmed) || SAFE_BLOB_URL_RE.test(trimmed)) return trimmed;
  }
  return null;
}

export const ChatTab: React.FC<ChatTabProps> = ({
  deviceId,
  currentUserName,
  chatMessages,
  chatInput,
  onChangeChatInput,
  sendingChat,
  canMutate,
  chatError,
  onSendChat,
  onMessageAppended,
  onRefreshMessages,
  userTypingPreview
}) => {
  const resolvedDeviceId = deviceId || chatMessages[0]?.device_id || '';

  const [wsMessages, setWsMessages] = useState<ChatMessage[]>([]);
  const [wsTypingPreview, setWsTypingPreview] = useState<ChatTypingPreview | null>(null);
  const [userChatWindowOpen, setUserChatWindowOpen] = useState<boolean>(false);
  const [confirmClearChat, setConfirmClearChat] = useState<boolean>(false);
  const [clearingChat, setClearingChat] = useState<boolean>(false);
  const [archivesAllowed, setArchivesAllowed] = useState<boolean>(true);
  const [archivesMinRole, setArchivesMinRole] = useState<string>('technician');
  const [archives, setArchives] = useState<ChatArchiveSummary[]>([]);
  const [selectedArchive, setSelectedArchive] = useState<ChatArchiveDetail | null>(null);
  const [loadingArchiveDetail, setLoadingArchiveDetail] = useState<boolean>(false);
  const [pendingAttachment, setPendingAttachment] = useState<{
    file: File;
    kind: 'image' | 'file';
    previewUrl: string | null;
  } | null>(null);
  const [uploadingAttachment, setUploadingAttachment] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);

  const imageInputRef = useRef<HTMLInputElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const streamEndRef = useRef<HTMLDivElement | null>(null);

  const typingActiveRef = useRef(false);
  const lastTypingPingAtRef = useRef(0);
  const typingIdleTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const previewExpiryTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const previewUrlRef = useRef<string | null>(null);

  const clearPendingAttachment = useCallback(() => {
    if (previewUrlRef.current) {
      URL.revokeObjectURL(previewUrlRef.current);
      previewUrlRef.current = null;
    }
    setPendingAttachment(null);
  }, []);

  useEffect(() => {
    return () => {
      if (previewUrlRef.current) {
        URL.revokeObjectURL(previewUrlRef.current);
        previewUrlRef.current = null;
      }
    };
  }, []);

  const emitTypingState = useCallback(
    (isTyping: boolean) => {
      if (!resolvedDeviceId || !canMutate) return;
      const now = Date.now();
      if (isTyping) {
        if (typingActiveRef.current && now - lastTypingPingAtRef.current < 1500) {
          return;
        }
        typingActiveRef.current = true;
        lastTypingPingAtRef.current = now;
        void sendChatTyping(resolvedDeviceId, true).catch(() => {});
      } else if (typingActiveRef.current) {
        typingActiveRef.current = false;
        lastTypingPingAtRef.current = 0;
        void sendChatTyping(resolvedDeviceId, false).catch(() => {});
      }
    },
    [resolvedDeviceId, canMutate]
  );

  useEffect(() => {
    return () => {
      if (typingIdleTimerRef.current) clearTimeout(typingIdleTimerRef.current);
      if (previewExpiryTimerRef.current) clearTimeout(previewExpiryTimerRef.current);
      if (typingActiveRef.current && resolvedDeviceId) {
        typingActiveRef.current = false;
        void sendChatTyping(resolvedDeviceId, false).catch(() => {});
      }
    };
  }, [resolvedDeviceId]);

  const refreshArchives = useCallback(async () => {
    if (!resolvedDeviceId) return;
    try {
      const res = await fetchDeviceChatArchives(resolvedDeviceId);
      setArchivesAllowed(Boolean(res.allowed));
      setArchivesMinRole(String(res.minRole || 'technician'));
      setArchives(Array.isArray(res.archives) ? res.archives : []);
    } catch {
      // Ignore archive refresh errors
    }
  }, [resolvedDeviceId]);

  useEffect(() => {
    if (!resolvedDeviceId) return;
    let active = true;
    fetchChatWindowStatus(resolvedDeviceId)
      .then((res) => {
        if (active) setUserChatWindowOpen(Boolean(res.chatWindowOpen));
      })
      .catch(() => {});
    fetchDeviceChatArchives(resolvedDeviceId)
      .then((res) => {
        if (!active) return;
        setArchivesAllowed(Boolean(res.allowed));
        setArchivesMinRole(String(res.minRole || 'technician'));
        setArchives(Array.isArray(res.archives) ? res.archives : []);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [resolvedDeviceId]);

  const handleClearChat = async () => {
    if (!resolvedDeviceId || !canMutate) return;
    if (!confirmClearChat) {
      setConfirmClearChat(true);
      return;
    }
    setConfirmClearChat(false);
    setClearingChat(true);
    setLocalError(null);
    try {
      const res = await clearDeviceChat(resolvedDeviceId);
      if (!res.success) {
        setLocalError(res.error || 'Failed to clear chat log.');
        return;
      }
      setWsMessages([]);
      setWsTypingPreview(null);
      onRefreshMessages?.();
      await refreshArchives();
    } catch (err: unknown) {
      setLocalError(err instanceof Error ? err.message : 'Failed to clear chat log.');
    } finally {
      setClearingChat(false);
    }
  };

  const handleOpenArchive = async (archiveId: string) => {
    if (!resolvedDeviceId) return;
    setLoadingArchiveDetail(true);
    setLocalError(null);
    try {
      const detail = await fetchDeviceChatArchiveDetail(resolvedDeviceId, archiveId);
      setSelectedArchive(detail);
    } catch (err: unknown) {
      setLocalError(err instanceof Error ? err.message : 'Failed to open archived chat log.');
    } finally {
      setLoadingArchiveDetail(false);
    }
  };

  // Subscribe to live /ws/telemetry chat_message & chat_typing_preview events when deviceId is known
  useEffect(() => {
    if (!resolvedDeviceId || userTypingPreview !== undefined) return;
    let cancelled = false;
    let ws: WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let attempt = 0;

    const connect = async () => {
      if (cancelled) return;
      let ticketQuery = '';
      try {
        const tk = await fetchWsTicket();
        if (tk?.ticket) ticketQuery = `&ticket=${encodeURIComponent(tk.ticket)}`;
      } catch {
        // Fallback to same-origin cookie
      }
      if (cancelled) return;

      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const sock = new WebSocket(
        `${proto}//${window.location.host}/ws/telemetry?deviceId=${encodeURIComponent(resolvedDeviceId)}${ticketQuery}`
      );
      ws = sock;

      sock.onopen = () => {
        attempt = 0;
      };

      sock.onmessage = (ev) => {
        if (cancelled) return;
        try {
          const msg = JSON.parse(ev.data) as Record<string, unknown>;
          if (msg.type === 'chat_typing_preview') {
            if (msg.deviceId && msg.deviceId !== resolvedDeviceId) return;
            const active = Boolean(msg.active);
            const nextPreview: ChatTypingPreview | null = active
              ? {
                  deviceId: String(msg.deviceId || resolvedDeviceId),
                  sender: String(msg.sender || 'End User'),
                  text: String(msg.text || ''),
                  active: true,
                  ts: typeof msg.ts === 'number' ? msg.ts : Date.now()
                }
              : null;
            setWsTypingPreview(nextPreview);
            if (previewExpiryTimerRef.current) clearTimeout(previewExpiryTimerRef.current);
            if (active) {
              previewExpiryTimerRef.current = setTimeout(() => {
                setWsTypingPreview(null);
              }, 8000);
            }
          } else if (msg.type === 'chat_window_state') {
            if (msg.deviceId && msg.deviceId !== resolvedDeviceId) return;
            setUserChatWindowOpen(Boolean(msg.open));
          } else if (msg.type === 'chat_cleared') {
            if (msg.deviceId && msg.deviceId !== resolvedDeviceId) return;
            setWsMessages([]);
            setWsTypingPreview(null);
            onRefreshMessages?.();
            void refreshArchives();
          } else if (msg.type === 'chat_message' && msg.message && typeof msg.message === 'object') {
            const incoming = msg.message as ChatMessage;
            if (incoming.device_id && incoming.device_id !== resolvedDeviceId) return;
            if (incoming.sender_role === 'end_user') {
              setWsTypingPreview(null);
            }
            setWsMessages((prev) => (prev.some((m) => m.id === incoming.id) ? prev : [...prev, incoming]));
            onMessageAppended?.(incoming);
            onRefreshMessages?.();
          }
        } catch {
          // Ignore malformed WS frames
        }
      };

      sock.onclose = (ev) => {
        if (cancelled) return;
        if (ev.code !== 1000 && ev.code !== 1008) {
          const delayMs = Math.min(30000, 1000 * Math.pow(2, attempt));
          attempt += 1;
          reconnectTimer = setTimeout(() => {
            if (!cancelled) void connect();
          }, delayMs);
        }
      };
    };

    void connect();

    return () => {
      cancelled = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      if (ws) {
        try {
          ws.close(1000, 'Chat tab closed');
        } catch {
          // Ignore close errors
        }
      }
    };
  }, [resolvedDeviceId, userTypingPreview, onMessageAppended, onRefreshMessages, refreshArchives]);

  const effectiveTypingPreview = userTypingPreview !== undefined ? userTypingPreview : wsTypingPreview;

  const mergedMessages = useMemo(() => {
    const byId = new Map<string, ChatMessage>();
    for (const m of chatMessages) byId.set(m.id, m);
    for (const m of wsMessages) {
      if (!byId.has(m.id)) byId.set(m.id, m);
    }
    return Array.from(byId.values()).sort(
      (a, b) => new Date(a.created_at).getTime() - new Date(b.created_at).getTime()
    );
  }, [chatMessages, wsMessages]);

  useEffect(() => {
    streamEndRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }, [mergedMessages.length, effectiveTypingPreview?.active, effectiveTypingPreview?.text]);

  const handleInputChange = (val: string) => {
    onChangeChatInput(val);
    if (!canMutate || !resolvedDeviceId) return;
    if (typingIdleTimerRef.current) clearTimeout(typingIdleTimerRef.current);
    if (val.trim().length > 0) {
      emitTypingState(true);
      typingIdleTimerRef.current = setTimeout(() => {
        emitTypingState(false);
      }, 2800);
    } else {
      emitTypingState(false);
    }
  };

  const stageSelectedFile = (file: File | undefined, kind: 'image' | 'file') => {
    if (!file) return;
    setLocalError(null);
    if (file.size <= 0) {
      setLocalError('Cannot attach an empty (0-byte) file.');
      return;
    }
    if (file.size > 25 * 1024 * 1024) {
      setLocalError('Attachment exceeds the 25 MiB live chat limit.');
      return;
    }
    const effectiveKind: 'image' | 'file' =
      kind === 'image' || (file.type && file.type.startsWith('image/')) ? 'image' : 'file';
    const previewUrl = effectiveKind === 'image' ? URL.createObjectURL(file) : null;
    if (previewUrlRef.current) {
      URL.revokeObjectURL(previewUrlRef.current);
    }
    previewUrlRef.current = previewUrl;
    setPendingAttachment({ file, kind: effectiveKind, previewUrl });
  };

  const handleFormSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canMutate) return;
    setLocalError(null);
    if (typingIdleTimerRef.current) clearTimeout(typingIdleTimerRef.current);
    emitTypingState(false);

    if (pendingAttachment) {
      if (!resolvedDeviceId) {
        setLocalError('Device context unavailable for attachment upload.');
        return;
      }
      setUploadingAttachment(true);
      try {
        const res = await uploadChatAttachment(resolvedDeviceId, pendingAttachment.file, {
          message: chatInput.trim(),
          sender: currentUserName || 'Technician',
          kind: pendingAttachment.kind
        });
        if (!res.success || !res.message) {
          setLocalError(res.error || 'Failed to upload chat attachment.');
          return;
        }
        const uploadedMsg = res.message;
        setWsMessages((prev) => (prev.some((m) => m.id === uploadedMsg.id) ? prev : [...prev, uploadedMsg]));
        onMessageAppended?.(uploadedMsg);
        onRefreshMessages?.();
        clearPendingAttachment();
        onChangeChatInput('');
      } catch (err: unknown) {
        setLocalError(err instanceof Error ? err.message : 'Failed to upload chat attachment.');
      } finally {
        setUploadingAttachment(false);
      }
      return;
    }

    if (!chatInput.trim() || sendingChat) return;
    onSendChat(e);
  };

  const handleInputPaste = (e: React.ClipboardEvent<HTMLInputElement>) => {
    const items = e.clipboardData?.items;
    if (!items || !canMutate) return;
    for (let i = 0; i < items.length; i++) {
      const item = items[i];
      if (item.kind === 'file' && item.type.startsWith('image/')) {
        const file = item.getAsFile();
        if (file) {
          e.preventDefault();
          stageSelectedFile(file, 'image');
          return;
        }
      }
    }
  };

  const activeError = localError || chatError;
  const isBusy = sendingChat || uploadingAttachment;

  return (
    <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '1rem', minHeight: '420px' }}>
      <style>{`
        @keyframes vitrineTypingDot {
          0%, 80%, 100% { opacity: 0.25; transform: translateY(0); }
          40% { opacity: 1; transform: translateY(-2px); }
        }
        .vitrine-typing-dots {
          display: inline-flex;
          align-items: center;
          gap: 2px;
          margin-left: 4px;
          vertical-align: middle;
        }
        .vitrine-typing-dots span {
          display: inline-block;
          width: 4px;
          height: 4px;
          border-radius: 50%;
          background: currentColor;
          animation: vitrineTypingDot 1.2s infinite ease-in-out both;
        }
        .vitrine-typing-dots span:nth-child(1) { animation-delay: -0.32s; }
        .vitrine-typing-dots span:nth-child(2) { animation-delay: -0.16s; }
        .vitrine-typing-dots span:nth-child(3) { animation-delay: 0s; }
      `}</style>

      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.75rem', flexWrap: 'wrap' }}>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem', flexWrap: 'wrap' }}>
            <h3 style={{ fontSize: '1.15rem', fontWeight: 600, margin: 0 }}>Real-Time End-User Chat</h3>
            <span
              id="chat-user-window-status"
              className={`status-pill ${userChatWindowOpen ? 'status-online' : 'status-offline'}`}
              style={{ fontSize: '0.68rem', padding: '0.12rem 0.5rem', display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}
              title={
                userChatWindowOpen
                  ? 'The Vitrine Live Chat popout window is currently open on the user desktop.'
                  : 'The Vitrine Live Chat popout window is currently closed on the user desktop.'
              }
            >
              <span
                style={{
                  width: '6px',
                  height: '6px',
                  borderRadius: '50%',
                  background: userChatWindowOpen ? '#34d399' : '#94a3b8',
                  display: 'inline-block'
                }}
              />
              {userChatWindowOpen ? 'User Chat Open' : 'User Chat Closed'}
            </span>
          </div>
          <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
            Live conversation with the Vitrine Live Chat popout window on the user&apos;s Windows/macOS/Linux desktop — supports text, images, screenshots, and files.
          </span>
        </div>
        {canMutate && mergedMessages.length > 0 && (
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
            {confirmClearChat && (
              <button
                type="button"
                className="btn-glass"
                style={{ fontSize: '0.74rem', padding: '0.28rem 0.6rem' }}
                onClick={() => setConfirmClearChat(false)}
              >
                Cancel
              </button>
            )}
            <button
              type="button"
              className={`btn-glass ${confirmClearChat ? 'btn-danger' : ''}`}
              style={{ fontSize: '0.74rem', padding: '0.28rem 0.65rem' }}
              disabled={clearingChat}
              onClick={() => void handleClearChat()}
              id="chat-clear-archive-btn"
              title="Archives the current chat log and clears the view for both tech and end user"
            >
              <Trash2 size={13} />
              <span>{clearingChat ? 'Archiving...' : confirmClearChat ? 'Confirm Clear & Archive' : 'Clear Chat'}</span>
            </button>
          </div>
        )}
      </div>

      {/* Chat Message Stream */}
      <div
        id="chat-message-stream"
        style={{
          flex: 1,
          maxHeight: '380px',
          minHeight: '220px',
          overflowY: 'auto',
          display: 'flex',
          flexDirection: 'column',
          gap: '0.75rem',
          padding: '0.65rem',
          background: 'var(--surface-panel-muted)',
          borderRadius: '8px'
        }}
      >
        {mergedMessages.length === 0 && !effectiveTypingPreview?.active ? (
          <div style={{ textAlign: 'center', color: 'var(--text-muted)', fontSize: '0.85rem', padding: '2rem 0' }}>
            No chat messages exchanged yet. Send a message, photo, or file to initiate contact with the user.
          </div>
        ) : (
          <>
            {mergedMessages.map((msg) => {
              const isTech = msg.sender_role === 'technician';
              const hasAttachment = Boolean(msg.attachment_name || msg.attachment_data_path || msg.attachment_url);
              const attUrl = hasAttachment
                ? sanitizeChatAttachmentUrl(
                    msg.attachment_url,
                    getChatAttachmentUrl(msg.device_id || resolvedDeviceId, msg.id)
                  )
                : null;
              const isImg = hasAttachment && isImageAttachment(msg);
              const attSizeLabel = formatChatBytes(msg.attachment_size);

              return (
                <div
                  key={msg.id}
                  style={{
                    alignSelf: isTech ? 'flex-end' : 'flex-start',
                    maxWidth: '75%',
                    background: isTech ? 'rgba(0, 242, 254, 0.14)' : 'var(--glass-bg)',
                    border: `1px solid ${isTech ? 'rgba(0, 242, 254, 0.35)' : 'var(--glass-border)'}`,
                    borderRadius: '12px',
                    padding: '0.75rem 1rem',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '0.45rem'
                  }}
                >
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      gap: '1rem',
                      fontSize: '0.72rem',
                      color: isTech ? 'var(--primary)' : 'var(--text-muted)'
                    }}
                  >
                    <strong>{msg.sender}</strong>
                    <span>{new Date(msg.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</span>
                  </div>

                  {(() => {
                    const safeAttUrl = sanitizeChatAttachmentUrl(attUrl);
                    return (
                      <>
                        {isImg && safeAttUrl && (
                          <a href={safeAttUrl} target="_blank" rel="noopener noreferrer" title={`Open ${msg.attachment_name || 'image'}`}>
                            <img
                              src={safeAttUrl}
                              alt={msg.attachment_name || 'Chat attachment'}
                              style={{
                                maxWidth: '280px',
                                maxHeight: '220px',
                                borderRadius: '8px',
                                objectFit: 'contain',
                                display: 'block',
                                border: '1px solid var(--glass-border)',
                                background: 'rgba(0,0,0,0.2)'
                              }}
                            />
                          </a>
                        )}

                        {hasAttachment && safeAttUrl && (!isImg || msg.attachment_name) && (
                          <a
                            href={safeAttUrl}
                            download={msg.attachment_name || 'attachment'}
                            target="_blank"
                            rel="noopener noreferrer"
                            style={{
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: '0.45rem',
                        padding: '0.35rem 0.6rem',
                        borderRadius: '8px',
                        background: 'rgba(255, 255, 255, 0.05)',
                        border: '1px solid var(--glass-border)',
                        color: 'var(--text-main)',
                        textDecoration: 'none',
                        fontSize: '0.76rem',
                        maxWidth: '100%'
                      }}
                    >
                      <FileText size={14} style={{ color: 'var(--primary)', flexShrink: 0 }} />
                      <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {msg.attachment_name || 'Attachment'}
                      </span>
                      {attSizeLabel && (
                        <span style={{ color: 'var(--text-dim)', fontSize: '0.7rem', flexShrink: 0 }}>
                          ({attSizeLabel})
                        </span>
                      )}
                      <Download size={13} style={{ color: 'var(--primary)', flexShrink: 0 }} />
                          </a>
                        )}
                      </>
                    );
                  })()}

                  {msg.message && (
                    <div style={{ fontSize: '0.85rem', color: 'var(--text-main)', lineHeight: 1.45, whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
                      {msg.message}
                    </div>
                  )}
                </div>
              );
            })}

            {/* Live End-User Typing Preview Bubble */}
            {effectiveTypingPreview?.active && (
              <div
                id="chat-user-typing-preview"
                style={{
                  alignSelf: 'flex-start',
                  maxWidth: '75%',
                  background: 'var(--glass-bg)',
                  border: '1px dashed rgba(56, 189, 248, 0.45)',
                  borderRadius: '12px',
                  padding: '0.65rem 0.95rem',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.3rem'
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.72rem', color: 'var(--primary)' }}>
                  <strong>{effectiveTypingPreview.sender || 'End User'}</strong>
                  <span
                    className="status-pill status-info"
                    style={{ fontSize: '0.65rem', padding: '0.05rem 0.4rem', textTransform: 'lowercase' }}
                  >
                    typing
                  </span>
                </div>
                <div style={{ fontSize: '0.84rem', color: 'var(--text-muted)', lineHeight: 1.45, whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
                  <span>{effectiveTypingPreview.text}</span>
                  <span className="vitrine-typing-dots" aria-label="typing">
                    <span />
                    <span />
                    <span />
                  </span>
                </div>
              </div>
            )}
          </>
        )}
        <div ref={streamEndRef} />
      </div>

      {activeError && (
        <div style={{ fontSize: '0.78rem', color: 'var(--accent-danger)' }}>{activeError}</div>
      )}

      {/* Staged Attachment Preview */}
      {canMutate && pendingAttachment && (
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '0.75rem',
            padding: '0.55rem 0.75rem',
            borderRadius: '8px',
            background: 'var(--surface-panel-muted)',
            border: '1px solid var(--glass-border)'
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', minWidth: 0 }}>
            {pendingAttachment.previewUrl ? (
              <img
                src={pendingAttachment.previewUrl}
                alt={pendingAttachment.file.name}
                style={{ width: '44px', height: '44px', objectFit: 'cover', borderRadius: '6px', border: '1px solid var(--glass-border)' }}
              />
            ) : (
              <FileText size={20} style={{ color: 'var(--primary)', flexShrink: 0 }} />
            )}
            <div style={{ minWidth: 0 }}>
              <div style={{ fontSize: '0.8rem', fontWeight: 600, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {pendingAttachment.file.name}
              </div>
              <div style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>
                {pendingAttachment.kind === 'image' ? 'Image attachment' : 'File attachment'} • {formatChatBytes(pendingAttachment.file.size)}
              </div>
            </div>
          </div>
          <button
            type="button"
            className="btn-glass btn-icon"
            onClick={clearPendingAttachment}
            aria-label="Remove staged attachment"
            title="Remove attachment"
          >
            <X size={14} />
          </button>
        </div>
      )}

      {/* Chat Form */}
      {canMutate && (
        <form
          onSubmit={handleFormSubmit}
          style={{
            display: 'flex',
            gap: '0.55rem',
            borderTop: '1px solid var(--glass-border)',
            paddingTop: '0.85rem',
            alignItems: 'center',
            flexWrap: 'wrap'
          }}
        >
          <input
            ref={imageInputRef}
            type="file"
            accept="image/*"
            style={{ display: 'none' }}
            onChange={(e) => {
              stageSelectedFile(e.target.files?.[0], 'image');
              if (imageInputRef.current) imageInputRef.current.value = '';
            }}
          />
          <input
            ref={fileInputRef}
            type="file"
            style={{ display: 'none' }}
            onChange={(e) => {
              stageSelectedFile(e.target.files?.[0], 'file');
              if (fileInputRef.current) fileInputRef.current.value = '';
            }}
          />
          <button
            type="button"
            className="btn-glass"
            style={{ padding: '0.5rem 0.65rem' }}
            disabled={isBusy || !resolvedDeviceId}
            onClick={() => imageInputRef.current?.click()}
            title="Attach photo or image (or paste image into message box)"
            id="chat-attach-image-btn"
          >
            <ImagePlus size={16} />
          </button>
          <button
            type="button"
            className="btn-glass"
            style={{ padding: '0.5rem 0.65rem' }}
            disabled={isBusy || !resolvedDeviceId}
            onClick={() => fileInputRef.current?.click()}
            title="Attach file (up to 25 MiB)"
            id="chat-attach-file-btn"
          >
            <Paperclip size={16} />
          </button>
          <input
            type="text"
            className="glass-input"
            style={{ flex: 1, minWidth: '200px' }}
            placeholder={
              pendingAttachment
                ? 'Add an optional caption or click Send...'
                : 'Type message to send to user live chat...'
            }
            value={chatInput}
            onChange={(e) => handleInputChange(e.target.value)}
            onPaste={handleInputPaste}
            disabled={isBusy}
          />
          <button
            type="submit"
            className="btn-glass btn-primary"
            disabled={isBusy || (!chatInput.trim() && !pendingAttachment)}
            id="chat-send-btn"
          >
            <Send size={15} /> {uploadingAttachment ? 'Uploading...' : 'Send Message'}
          </button>
        </form>
      )}

      {/* Archived Chat Logs History */}
      <div
        style={{
          borderTop: '1px solid var(--glass-border)',
          paddingTop: '0.8rem',
          display: 'flex',
          flexDirection: 'column',
          gap: '0.5rem'
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-muted)' }}>
          <History size={14} color="var(--primary)" />
          <span>Cleared Chat Log Archives ({archivesAllowed ? archives.length : 'Restricted'})</span>
        </div>
        {!archivesAllowed ? (
          <div
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '0.4rem',
              fontSize: '0.75rem',
              color: 'var(--text-dim)',
              padding: '0.4rem 0.65rem',
              borderRadius: '6px',
              background: 'var(--surface-panel-muted)',
              border: '1px solid var(--glass-border)'
            }}
          >
            <Lock size={13} />
            <span>
              Viewing cleared chat archives is restricted by policy to <strong>{archivesMinRole}</strong> or higher.
            </span>
          </div>
        ) : archives.length === 0 ? (
          <div style={{ fontSize: '0.75rem', color: 'var(--text-dim)' }}>
            No cleared chat logs archived yet. Clicking <strong>Clear Chat</strong> saves a read-only verbatim snapshot here.
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem', maxHeight: '150px', overflowY: 'auto' }}>
            {archives.map((arc) => (
              <button
                key={arc.id}
                type="button"
                className="btn-glass"
                onClick={() => void handleOpenArchive(arc.id)}
                disabled={loadingArchiveDetail}
                style={{
                  justifyContent: 'space-between',
                  padding: '0.4rem 0.7rem',
                  fontSize: '0.75rem',
                  textAlign: 'left',
                  flexShrink: 0
                }}
              >
                <span>
                  Cleared by <strong>{arc.cleared_by}</strong> • {new Date(arc.cleared_at).toLocaleString()}
                </span>
                <span style={{ color: 'var(--text-dim)', fontFamily: 'var(--font-mono)' }}>
                  {arc.message_count} msg{arc.message_count === 1 ? '' : 's'}
                </span>
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Read-Only Verbatim Archive Popup */}
      {selectedArchive && (
        <div
          onClick={(e) => {
            if (e.target === e.currentTarget) setSelectedArchive(null);
          }}
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(2, 6, 23, 0.75)',
            backdropFilter: 'blur(6px)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 1100,
            padding: '1rem'
          }}
        >
          <div
            className="glass-card"
            role="dialog"
            aria-modal="true"
            aria-label="Archived Chat Log"
            style={{
              width: 'min(720px, 100%)',
              maxHeight: '85vh',
              display: 'flex',
              flexDirection: 'column',
              gap: '0.75rem',
              background: 'var(--surface-elevated)',
              border: '1px solid var(--border-glass)',
              overflow: 'hidden'
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem' }}>
              <div>
                <h4 style={{ margin: 0, fontSize: '1rem', fontWeight: 700 }}>
                  Archived Chat Log (Read-Only)
                </h4>
                <div style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>
                  Cleared by <strong>{selectedArchive.cleared_by}</strong> on{' '}
                  {new Date(selectedArchive.cleared_at).toLocaleString()} • {selectedArchive.message_count} message(s)
                </div>
              </div>
              <button
                type="button"
                className="btn-glass btn-icon"
                onClick={() => setSelectedArchive(null)}
                aria-label="Close archived chat log"
              >
                <X size={16} />
              </button>
            </div>
            <div
              style={{
                flex: 1,
                overflowY: 'auto',
                display: 'flex',
                flexDirection: 'column',
                gap: '0.6rem',
                padding: '0.6rem',
                borderRadius: '8px',
                background: 'var(--surface-panel-muted)'
              }}
            >
              {(selectedArchive.messages || []).map((msg) => {
                const isTech = msg.sender_role === 'technician';
                const hasAttachment = Boolean(msg.attachment_name || msg.attachment_data_path || msg.attachment_url);
                const attUrl = hasAttachment
                  ? sanitizeChatAttachmentUrl(
                      msg.attachment_url,
                      getChatAttachmentUrl(msg.device_id || resolvedDeviceId, msg.id)
                    )
                  : null;
                const isImg = hasAttachment && isImageAttachment(msg);
                return (
                  <div
                    key={msg.id}
                    style={{
                      alignSelf: isTech ? 'flex-end' : 'flex-start',
                      maxWidth: '80%',
                      background: isTech ? 'rgba(0, 242, 254, 0.12)' : 'var(--glass-bg)',
                      border: `1px solid ${isTech ? 'rgba(0, 242, 254, 0.3)' : 'var(--glass-border)'}`,
                      borderRadius: '10px',
                      padding: '0.55rem 0.85rem',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '0.35rem'
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', gap: '0.85rem', fontSize: '0.7rem', color: isTech ? 'var(--primary)' : 'var(--text-muted)' }}>
                      <strong>{msg.sender}</strong>
                      <span>{new Date(msg.created_at).toLocaleString()}</span>
                    </div>
                    {isImg && attUrl && (
                      <a href={attUrl} target="_blank" rel="noopener noreferrer">
                        <img
                          src={attUrl}
                          alt={msg.attachment_name || 'Archived attachment'}
                          style={{ maxWidth: '240px', maxHeight: '190px', borderRadius: '6px', objectFit: 'contain', display: 'block' }}
                        />
                      </a>
                    )}
                    {hasAttachment && attUrl && !isImg && (
                      <a href={attUrl} target="_blank" rel="noopener noreferrer" style={{ fontSize: '0.74rem', color: 'var(--primary)' }}>
                        {msg.attachment_name || 'Attachment'}
                      </a>
                    )}
                    {msg.message && (
                      <div style={{ fontSize: '0.82rem', color: 'var(--text-main)', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
                        {msg.message}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
