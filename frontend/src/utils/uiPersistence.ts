import { useCallback, useState } from 'react';

export const VALID_CONSOLE_VIEWS = [
  'dashboard',
  'devices',
  'device-detail',
  'alerts',
  'documentation',
  'audit',
  'policies',
  'patching',
  'scripts',
  'self-healing',
  'tasks',
  'topology',
  'virtualization',
  'recordings',
  'psa',
  'backups',
  'shadow-it',
  'migrations',
  'settings'
] as const;

export type ConsoleViewId = (typeof VALID_CONSOLE_VIEWS)[number];

const VALID_VIEW_SET = new Set<string>(VALID_CONSOLE_VIEWS);

export interface PersistedNavState {
  view: string;
  selectedDeviceId: string | null;
  deviceDetailReturnView: 'dashboard' | 'devices';
  selectedTenantId: string;
  scrollY: number;
}

const NAV_STORAGE_KEY = 'vitrine_nav_state_v1';
const TABS_STORAGE_KEY = 'vitrine_view_tabs_v1';

const DEFAULT_NAV_STATE: PersistedNavState = {
  view: 'dashboard',
  selectedDeviceId: null,
  deviceDetailReturnView: 'devices',
  selectedTenantId: 'all',
  scrollY: 0
};

export function readPersistedNavState(): PersistedNavState {
  try {
    if (typeof window === 'undefined' || !window.sessionStorage) {
      return { ...DEFAULT_NAV_STATE };
    }
    const raw = window.sessionStorage.getItem(NAV_STORAGE_KEY);
    if (!raw) return { ...DEFAULT_NAV_STATE };
    const parsed = JSON.parse(raw) as Partial<Record<keyof PersistedNavState, unknown>>;
    const view =
      typeof parsed.view === 'string' && VALID_VIEW_SET.has(parsed.view)
        ? parsed.view
        : DEFAULT_NAV_STATE.view;
    const selectedDeviceId =
      typeof parsed.selectedDeviceId === 'string' && parsed.selectedDeviceId.trim().length > 0
        ? parsed.selectedDeviceId.trim()
        : null;
    const deviceDetailReturnView: 'dashboard' | 'devices' =
      parsed.deviceDetailReturnView === 'dashboard' || parsed.deviceDetailReturnView === 'devices'
        ? parsed.deviceDetailReturnView
        : 'devices';
    const selectedTenantId =
      typeof parsed.selectedTenantId === 'string' && parsed.selectedTenantId.trim().length > 0
        ? parsed.selectedTenantId.trim()
        : 'all';
    const scrollNum = Number(parsed.scrollY);
    const scrollY = Number.isFinite(scrollNum) && scrollNum >= 0 ? Math.round(scrollNum) : 0;
    return {
      view,
      selectedDeviceId,
      deviceDetailReturnView,
      selectedTenantId,
      scrollY
    };
  } catch {
    return { ...DEFAULT_NAV_STATE };
  }
}

export function writePersistedNavState(patch: Partial<PersistedNavState>): void {
  try {
    if (typeof window === 'undefined' || !window.sessionStorage) return;
    const current = readPersistedNavState();
    const next: PersistedNavState = {
      view:
        typeof patch.view === 'string' && VALID_VIEW_SET.has(patch.view)
          ? patch.view
          : current.view,
      selectedDeviceId:
        patch.selectedDeviceId !== undefined
          ? typeof patch.selectedDeviceId === 'string' && patch.selectedDeviceId.trim().length > 0
            ? patch.selectedDeviceId.trim()
            : null
          : current.selectedDeviceId,
      deviceDetailReturnView:
        patch.deviceDetailReturnView === 'dashboard' || patch.deviceDetailReturnView === 'devices'
          ? patch.deviceDetailReturnView
          : current.deviceDetailReturnView,
      selectedTenantId:
        patch.selectedTenantId !== undefined
          ? typeof patch.selectedTenantId === 'string' && patch.selectedTenantId.trim().length > 0
            ? patch.selectedTenantId.trim()
            : 'all'
          : current.selectedTenantId,
      scrollY:
        patch.scrollY !== undefined
          ? Number.isFinite(Number(patch.scrollY)) && Number(patch.scrollY) >= 0
            ? Math.round(Number(patch.scrollY))
            : 0
          : current.scrollY
    };
    window.sessionStorage.setItem(NAV_STORAGE_KEY, JSON.stringify(next));
  } catch {
    // Ignore sessionStorage failures (private mode / quota)
  }
}

function readAllTabs(): Record<string, string> {
  try {
    if (typeof window === 'undefined' || !window.sessionStorage) return {};
    const raw = window.sessionStorage.getItem(TABS_STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(parsed)) {
      if (typeof v === 'string') {
        out[k] = v;
      }
    }
    return out;
  } catch {
    return {};
  }
}

export function readPersistedTab<T extends string>(
  key: string,
  allowed: readonly T[],
  fallback: T
): T {
  const tabs = readAllTabs();
  const value = tabs[key];
  if (typeof value === 'string' && (allowed as readonly string[]).includes(value)) {
    return value as T;
  }
  return fallback;
}

export function writePersistedTab(key: string, value: string): void {
  try {
    if (typeof window === 'undefined' || !window.sessionStorage) return;
    const tabs = readAllTabs();
    tabs[key] = value;
    window.sessionStorage.setItem(TABS_STORAGE_KEY, JSON.stringify(tabs));
  } catch {
    // Ignore sessionStorage failures
  }
}

export function clearPersistedUiState(): void {
  try {
    if (typeof window === 'undefined' || !window.sessionStorage) return;
    window.sessionStorage.removeItem(NAV_STORAGE_KEY);
    window.sessionStorage.removeItem(TABS_STORAGE_KEY);
  } catch {
    // Ignore sessionStorage failures
  }
}

export function usePersistedTab<T extends string>(
  key: string,
  allowed: readonly T[],
  fallback: T
): [T, (next: T) => void] {
  const [value, setValue] = useState<T>(() => readPersistedTab(key, allowed, fallback));

  const setPersistedValue = useCallback(
    (next: T) => {
      if (!(allowed as readonly string[]).includes(next)) {
        return;
      }
      writePersistedTab(key, next);
      setValue(next);
    },
    [key, allowed]
  );

  return [value, setPersistedValue];
}
