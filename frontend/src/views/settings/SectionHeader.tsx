import React from 'react';

interface SectionHeaderProps {
  title: string;
  subtitle: string;
  accentColor?: string;
}

export const SectionHeader: React.FC<SectionHeaderProps> = ({
  title,
  subtitle,
  accentColor = 'var(--primary)'
}) => (
  <div
    style={{
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'space-between',
      gap: '1rem',
      paddingTop: '1.15rem',
      paddingBottom: '0.35rem',
      borderTop: '1px solid rgba(148, 163, 184, 0.2)',
      marginTop: '0.4rem'
    }}
  >
    <div>
      <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem' }}>
        <span
          style={{
            width: '4px',
            height: '18px',
            borderRadius: '4px',
            background: accentColor,
            display: 'inline-block'
          }}
        />
        <h3 style={{ margin: 0, fontSize: '1.08rem', fontWeight: 700, letterSpacing: '0.01em' }}>
          {title}
        </h3>
      </div>
      <p style={{ margin: '0.2rem 0 0 0.95rem', fontSize: '0.78rem', color: 'var(--text-muted)' }}>
        {subtitle}
      </p>
    </div>
  </div>
);
