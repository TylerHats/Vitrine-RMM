import React from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';

interface ErrorBoundaryProps {
  children: React.ReactNode;
  fallbackTitle?: string;
  compact?: boolean;
  onReset?: () => void;
}

interface ErrorBoundaryState {
  hasError: boolean;
  errorMessage: string;
}

/**
 * Catches unexpected runtime errors inside lazy views, modals, or popout windows
 * so a single panel crash cannot white-screen the entire console.
 */
export class ErrorBoundary extends React.Component<ErrorBoundaryProps, ErrorBoundaryState> {
  public state: ErrorBoundaryState = {
    hasError: false,
    errorMessage: ''
  };

  public static getDerivedStateFromError(error: unknown): ErrorBoundaryState {
    const message = error instanceof Error ? error.message : 'An unexpected rendering error occurred.';
    return { hasError: true, errorMessage: message };
  }

  public componentDidCatch(error: unknown, errorInfo: React.ErrorInfo): void {
    console.error('[VitrineUI ErrorBoundary]', error, errorInfo);
  }

  private handleReset = (): void => {
    this.setState({ hasError: false, errorMessage: '' });
    if (this.props.onReset) {
      this.props.onReset();
    }
  };

  public render(): React.ReactNode {
    if (!this.state.hasError) {
      return this.props.children;
    }

    const title = this.props.fallbackTitle || 'Something went wrong in this view';

    return (
      <div
        className="glass-card"
        style={{
          padding: this.props.compact ? '1.25rem' : '2rem',
          margin: this.props.compact ? '0.5rem' : '1.5rem auto',
          maxWidth: '580px',
          border: '1px solid rgba(239, 68, 68, 0.35)',
          background: 'rgba(239, 68, 68, 0.08)',
          display: 'flex',
          flexDirection: 'column',
          gap: '0.85rem'
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', color: 'var(--accent-danger)', fontWeight: 600 }}>
          <AlertTriangle size={18} />
          <span>{title}</span>
        </div>
        <div style={{ fontSize: '0.84rem', color: 'var(--text-muted)', wordBreak: 'break-word' }}>
          {this.state.errorMessage || 'An unexpected UI error occurred.'}
        </div>
        <div style={{ display: 'flex', gap: '0.65rem', flexWrap: 'wrap' }}>
          <button type="button" className="btn-glass btn-primary" onClick={this.handleReset}>
            <RefreshCw size={14} /> Try Again
          </button>
          <button type="button" className="btn-glass" onClick={() => window.location.reload()}>
            Reload Application
          </button>
        </div>
      </div>
    );
  }
}
