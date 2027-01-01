import { useEffect } from 'react';

let activeModalLocks = 0;
let savedHtmlOverflow = '';
let savedBodyOverflow = '';

export function useModalScrollLock(active: boolean): void {
  useEffect(() => {
    if (!active) return;
    if (activeModalLocks === 0) {
      savedHtmlOverflow = document.documentElement.style.overflow;
      savedBodyOverflow = document.body.style.overflow;
      document.documentElement.style.overflow = 'hidden';
      document.body.style.overflow = 'hidden';
    }
    activeModalLocks += 1;
    return () => {
      activeModalLocks = Math.max(0, activeModalLocks - 1);
      if (activeModalLocks === 0) {
        document.documentElement.style.overflow = savedHtmlOverflow;
        document.body.style.overflow = savedBodyOverflow;
      }
    };
  }, [active]);
}
