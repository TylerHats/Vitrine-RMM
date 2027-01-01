import React, { useCallback, useState } from 'react';
import { ArrowDown, ArrowUp, ArrowUpDown } from 'lucide-react';

export type SortDirection = 'asc' | 'desc' | null;

// eslint-disable-next-line react-refresh/only-export-components
export function useTableSort<K extends string = string>() {
  const [sortKey, setSortKey] = useState<K | null>(null);
  const [sortDir, setSortDir] = useState<SortDirection>(null);

  const toggleSort = useCallback((nextKey: K) => {
    if (sortKey !== nextKey) {
      setSortKey(nextKey);
      setSortDir('asc');
      return;
    }
    if (sortDir === 'asc') {
      setSortDir('desc');
    } else if (sortDir === 'desc') {
      setSortKey(null);
      setSortDir(null);
    } else {
      setSortDir('asc');
    }
  }, [sortKey, sortDir]);

  const sortItems = useCallback(
    <T,>(items: T[], accessor: (item: T, key: K) => string | number | boolean | null | undefined): T[] => {
      if (!sortKey || !sortDir) return items;
      const mult = sortDir === 'asc' ? 1 : -1;
      return [...items].sort((a, b) => {
        const av = accessor(a, sortKey);
        const bv = accessor(b, sortKey);
        const aEmpty = av === null || av === undefined || av === '';
        const bEmpty = bv === null || bv === undefined || bv === '';
        if (aEmpty && bEmpty) return 0;
        if (aEmpty) return 1;
        if (bEmpty) return -1;
        if (typeof av === 'number' && typeof bv === 'number') {
          return (av - bv) * mult;
        }
        if (typeof av === 'boolean' && typeof bv === 'boolean') {
          return (Number(av) - Number(bv)) * mult;
        }
        return String(av).localeCompare(String(bv), undefined, { numeric: true, sensitivity: 'base' }) * mult;
      });
    },
    [sortKey, sortDir]
  );

  return { sortKey, sortDir, toggleSort, sortItems };
}

interface SortableThProps<K extends string> {
  label: string;
  columnKey: K;
  activeKey: K | null;
  direction: SortDirection;
  onSort: (key: K) => void;
  title?: string;
  style?: React.CSSProperties;
}

export function SortableTh<K extends string>({
  label,
  columnKey,
  activeKey,
  direction,
  onSort,
  title,
  style
}: SortableThProps<K>): React.ReactElement {
  const isActive = activeKey === columnKey && direction !== null;
  return (
    <th
      style={{
        cursor: 'pointer',
        userSelect: 'none',
        whiteSpace: 'nowrap',
        ...style
      }}
      onClick={() => onSort(columnKey)}
      title={title ? `${title} — click to sort (asc / desc / reset)` : `Sort by ${label} (asc / desc / reset)`}
    >
      <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.28rem' }}>
        <span>{label}</span>
        {isActive ? (
          direction === 'asc' ? (
            <ArrowUp size={12} style={{ color: 'var(--primary)' }} />
          ) : (
            <ArrowDown size={12} style={{ color: 'var(--primary)' }} />
          )
        ) : (
          <ArrowUpDown size={11} style={{ opacity: 0.4 }} />
        )}
      </span>
    </th>
  );
}
