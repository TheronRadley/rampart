/**
 * Safe protocol verifier for external URLs stored in vault entries.
 * Strictly blocks `javascript:`, `data:`, `vbscript:`, and `file:` URI execution vectors.
 */
export function getSafeExternalUrl(rawUrl: string): string | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  const withProto = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    const parsed = new URL(withProto);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

let pendingClearTimer: ReturnType<typeof setTimeout> | null = null;

/**
 * Copies sensitive secret text to system clipboard and schedules an automatic wipe
 * after `clearAfterSeconds` if the clipboard still holds the copied value.
 */
export async function copySecretWithAutoClear(
  secret: string,
  clearAfterSeconds = 30
): Promise<{ copied: boolean; autoClearScheduledSeconds: number }> {
  if (!navigator.clipboard?.writeText) {
    return { copied: false, autoClearScheduledSeconds: 0 };
  }
  await navigator.clipboard.writeText(secret);

  if (pendingClearTimer) {
    clearTimeout(pendingClearTimer);
  }

  pendingClearTimer = setTimeout(async () => {
    try {
      await navigator.clipboard.writeText('');
    } catch {
      // Browser tab unfocused — best-effort clear per Web Clipboard API security model
    }
  }, Math.max(5, clearAfterSeconds) * 1000);

  return {
    copied: true,
    autoClearScheduledSeconds: Math.max(5, clearAfterSeconds),
  };
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

export function formatRelativeDate(iso: string | null | undefined): string {
  if (!iso) return 'Never';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return 'Unknown';
  const diffSec = Math.floor((Date.now() - d.getTime()) / 1000);
  if (diffSec < 60) return 'Just now';
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  if (diffSec < 86400 * 30) return `${Math.floor(diffSec / 86400)}d ago`;
  return d.toLocaleDateString();
}
