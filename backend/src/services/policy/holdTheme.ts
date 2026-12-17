export interface BlankScreenHoldTheme {
  mode: 'black' | 'branded_message' | 'video';
  title: string;
  message: string;
  backgroundColor: string;
  accentColor: string;
  textColor: string;
  videoUrl: string;
  videoSha256: string;
  videoFilename: string;
  playAudio: boolean;
  loopVideo: boolean;
  showBrandLogo: boolean;
  showMessageOverlay: boolean;
}

export const DEFAULT_BLANK_SCREEN_HOLD_THEME: BlankScreenHoldTheme = {
  mode: 'branded_message',
  title: 'IT Support Maintenance in Progress',
  message:
    'An authorized technician is actively working on this workstation. Your screen is hidden for privacy and will return shortly.',
  backgroundColor: '#070b14',
  accentColor: '#00f2fe',
  textColor: '#f8fafc',
  videoUrl: '',
  videoSha256: '',
  videoFilename: '',
  playAudio: false,
  loopVideo: true,
  showBrandLogo: true,
  showMessageOverlay: true
};

export function getDefaultBlankScreenHoldTheme(): BlankScreenHoldTheme {
  return { ...DEFAULT_BLANK_SCREEN_HOLD_THEME };
}

export function parsePolicyBlankScreenTheme(rawJson?: string | null): BlankScreenHoldTheme {
  if (!rawJson) return getDefaultBlankScreenHoldTheme();
  try {
    const parsed = typeof rawJson === 'string' ? JSON.parse(rawJson) : rawJson;
    if (!parsed || typeof parsed !== 'object') return getDefaultBlankScreenHoldTheme();
    const modeRaw = String((parsed as any).mode || '').trim().toLowerCase();
    const mode: BlankScreenHoldTheme['mode'] =
      modeRaw === 'black' || modeRaw === 'video' || modeRaw === 'branded_message' ? modeRaw : 'branded_message';
    const safeColor = (v: unknown, fallback: string) =>
      /^#[0-9a-fA-F]{6}$/.test(String(v || '').trim()) ? String(v).trim() : fallback;
    const rawVideoUrl = String((parsed as any).videoUrl || '').trim();
    const safeVideoUrl =
      rawVideoUrl === '' || /^\/api\/hold-themes\/media\/ht-[a-zA-Z0-9._-]+\.(mp4|webm)$/.test(rawVideoUrl)
        ? rawVideoUrl
        : '';
    return {
      mode,
      title: String((parsed as any).title ?? DEFAULT_BLANK_SCREEN_HOLD_THEME.title).slice(0, 140),
      message: String((parsed as any).message ?? DEFAULT_BLANK_SCREEN_HOLD_THEME.message).slice(0, 800),
      backgroundColor: safeColor((parsed as any).backgroundColor, DEFAULT_BLANK_SCREEN_HOLD_THEME.backgroundColor),
      accentColor: safeColor((parsed as any).accentColor, DEFAULT_BLANK_SCREEN_HOLD_THEME.accentColor),
      textColor: safeColor((parsed as any).textColor, DEFAULT_BLANK_SCREEN_HOLD_THEME.textColor),
      videoUrl: safeVideoUrl,
      videoSha256: /^[a-f0-9]{64}$/i.test(String((parsed as any).videoSha256 || '').trim())
        ? String((parsed as any).videoSha256).trim().toLowerCase()
        : '',
      videoFilename: String((parsed as any).videoFilename || '').replace(/[^a-zA-Z0-9._-]/g, '').slice(0, 120),
      playAudio: Boolean((parsed as any).playAudio),
      loopVideo: (parsed as any).loopVideo !== false,
      showBrandLogo: (parsed as any).showBrandLogo !== false,
      showMessageOverlay: (parsed as any).showMessageOverlay !== false
    };
  } catch {
    return getDefaultBlankScreenHoldTheme();
  }
}
