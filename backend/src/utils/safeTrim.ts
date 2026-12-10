// Linear-time string trimming helpers. Regexes such as /\/+$/ or /^-+|-+$/g scan from every start
// position and take quadratic time on long runs of the same character (CodeQL js/polynomial-redos).

export function trimEndChars(value: string, chars: string): string {
  let end = value.length;
  while (end > 0 && chars.includes(value[end - 1])) end--;
  return value.slice(0, end);
}

export function trimStartChars(value: string, chars: string): string {
  let start = 0;
  while (start < value.length && chars.includes(value[start])) start++;
  return value.slice(start);
}

export function trimChars(value: string, chars: string): string {
  return trimStartChars(trimEndChars(value, chars), chars);
}

/** Removes everything from the first occurrence of `marker` onward (e.g. a semver "-pre" suffix). */
export function cutAtFirst(value: string, marker: string): string {
  const idx = value.indexOf(marker);
  return idx === -1 ? value : value.slice(0, idx);
}

/** Returns the run of ASCII digits at the very end of `value` (after trimming whitespace), or ''. */
export function trailingDigits(value: string): string {
  const s = value.trimEnd();
  let start = s.length;
  while (start > 0 && s.charCodeAt(start - 1) >= 48 && s.charCodeAt(start - 1) <= 57) start--;
  return s.slice(start);
}
