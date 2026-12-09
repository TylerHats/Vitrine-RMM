import React from 'react';
import { Send } from 'lucide-react';
import type { ChatMessage } from '../../types/index.js';

interface ChatTabProps {
  chatMessages: ChatMessage[];
  chatInput: string;
  onChangeChatInput: (val: string) => void;
  sendingChat: boolean;
  canMutate: boolean;
  chatError: string | null;
  onSendChat: (e: React.FormEvent) => void;
}

export const ChatTab: React.FC<ChatTabProps> = ({
  chatMessages,
  chatInput,
  onChangeChatInput,
  sendingChat,
  canMutate,
  chatError,
  onSendChat
}) => {
  return (
    <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '1rem', minHeight: '400px' }}>
      <div>
        <h3 style={{ fontSize: '1.15rem', fontWeight: 600 }}>Real-Time End-User Chat</h3>
        <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
          Messages delivered instantly to the Vitrine Tray companion agent on the user&apos;s active Windows/macOS/Linux session.
        </span>
      </div>

      {/* Chat Message Stream */}
      <div
        style={{
          flex: 1,
          maxHeight: '340px',
          overflowY: 'auto',
          display: 'flex',
          flexDirection: 'column',
          gap: '0.75rem',
          padding: '0.5rem',
          background: 'var(--surface-panel-muted)',
          borderRadius: '8px'
        }}
      >
        {chatMessages.length === 0 ? (
          <div style={{ textAlign: 'center', color: 'var(--text-muted)', fontSize: '0.85rem', padding: '2rem 0' }}>
            No chat messages exchanged yet. Send a message to initiate contact with the user.
          </div>
        ) : (
          chatMessages.map((msg) => {
            const isTech = msg.sender_role === 'technician';
            return (
              <div
                key={msg.id}
                style={{
                  alignSelf: isTech ? 'flex-end' : 'flex-start',
                  maxWidth: '75%',
                  background: isTech ? 'rgba(0, 242, 254, 0.14)' : 'var(--glass-bg)',
                  border: `1px solid ${isTech ? 'rgba(0, 242, 254, 0.35)' : 'var(--glass-border)'}`,
                  borderRadius: '12px',
                  padding: '0.75rem 1rem'
                }}
              >
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    gap: '1rem',
                    fontSize: '0.72rem',
                    color: isTech ? 'var(--primary)' : 'var(--text-muted)',
                    marginBottom: '0.25rem'
                  }}
                >
                  <strong>{msg.sender}</strong>
                  <span>{new Date(msg.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</span>
                </div>
                <div style={{ fontSize: '0.85rem', color: 'var(--text-main)', lineHeight: 1.45 }}>{msg.message}</div>
              </div>
            );
          })
        )}
      </div>

      {chatError && (
        <div style={{ fontSize: '0.78rem', color: 'var(--accent-danger)' }}>{chatError}</div>
      )}

      {/* Chat Form */}
      {canMutate && (
        <form
          onSubmit={onSendChat}
          style={{
            display: 'flex',
            gap: '0.65rem',
            borderTop: '1px solid var(--glass-border)',
            paddingTop: '0.85rem'
          }}
        >
          <input
            type="text"
            className="glass-input"
            placeholder="Type message to pop up on user's desktop..."
            value={chatInput}
            onChange={(e) => onChangeChatInput(e.target.value)}
            disabled={sendingChat}
          />
          <button
            type="submit"
            className="btn-glass btn-primary"
            disabled={sendingChat || !chatInput.trim()}
          >
            <Send size={15} /> Send Message
          </button>
        </form>
      )}
    </div>
  );
};
