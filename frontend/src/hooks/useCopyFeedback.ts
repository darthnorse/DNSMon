import { useEffect, useRef, useState } from 'react';
import { copyToClipboard } from '../utils/clipboard';

const FEEDBACK_MS = 2000;

export function useCopyFeedback() {
  const [copiedText, setCopiedText] = useState<string | null>(null);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => () => {
    if (timerRef.current) clearTimeout(timerRef.current);
  }, []);

  const copy = async (text: string): Promise<void> => {
    await copyToClipboard(text);
    setCopiedText(text);
    if (timerRef.current) clearTimeout(timerRef.current);
    timerRef.current = setTimeout(() => setCopiedText(null), FEEDBACK_MS);
  };

  return { copiedText, copy };
}
