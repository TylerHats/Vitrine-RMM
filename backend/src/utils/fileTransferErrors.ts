/**
 * Maps raw file-transfer failures (agent VFT1 errors, shell fallbacks) to an HTTP
 * status and a plain-language message that can be shown to a technician.
 */
export interface FileTransferErrorInfo {
  status: number;
  error: string;
  detail?: string;
}

export function classifyFileTransferError(raw: unknown): FileTransferErrorInfo {
  const detail = String((raw as any)?.message ?? raw ?? '').trim();
  const msg = detail.toLowerCase();

  if (/is a directory|eisdir/.test(msg)) {
    return { status: 400, error: 'That path is a folder. Choose a single file to download.', detail };
  }
  if (/no such file|not_found|not found|enoent|cannot find/.test(msg)) {
    return { status: 404, error: 'That file was not found on the device.', detail };
  }
  if (/permission denied|access is denied|eacces|eperm/.test(msg)) {
    return { status: 403, error: 'The agent does not have permission to read that file.', detail };
  }
  if (/exceeds 10\s*mb/.test(msg)) {
    return {
      status: 413,
      error: 'This file is larger than 10 MB. Use the chunked download for large files.',
      detail
    };
  }
  if (/unreadable|not a regular file|special file/.test(msg)) {
    return { status: 422, error: 'That file cannot be downloaded (it is not a regular, readable file).', detail };
  }
  if (/tunnel unavailable|session is unavailable|disconnected|offline|timed out/.test(msg)) {
    return { status: 503, error: 'This device is offline or reconnecting. Try again in a minute.', detail };
  }
  if (/aborted/.test(msg)) {
    return { status: 499, error: 'The download was cancelled.', detail };
  }
  return { status: 502, error: detail || 'The file could not be retrieved from the device.', detail };
}
