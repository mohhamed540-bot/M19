import React, { useMemo, useState } from 'react';
import { ImageOff, RotateCw } from 'lucide-react';
import { getCloudinaryFallbackImageUrls } from '../utils/mediaUrl';

export interface ResilientMediaImageProps {
  src: string;
  rawOriginalUrl?: string | null;
  fallbackUrls?: string[];
  alt: string;
  className?: string;
  style?: React.CSSProperties;
  loading?: 'lazy' | 'eager';
  decoding?: 'async' | 'sync' | 'auto';
  title?: string;
  compactFallback?: boolean;
  fallbackLabel?: string;
  onClick?: (e: React.MouseEvent<HTMLElement>) => void;
  onPermanentError?: () => void;
}

export const ResilientMediaImage: React.FC<ResilientMediaImageProps> = ({
  src,
  rawOriginalUrl,
  fallbackUrls,
  alt,
  className = '',
  style,
  loading = 'lazy',
  decoding = 'async',
  title,
  compactFallback = false,
  fallbackLabel = 'تعذر تحميل الصورة',
  onClick,
  onPermanentError
}) => {
  const candidates = useMemo(() => {
    const merged: string[] = [];
    const push = (u?: string | null) => {
      const clean = typeof u === 'string' ? u.trim() : '';
      if (clean && !merged.includes(clean)) merged.push(clean);
    };
    push(src);
    if (Array.isArray(fallbackUrls)) {
      for (const f of fallbackUrls) push(f);
    }
    for (const c of getCloudinaryFallbackImageUrls(src, rawOriginalUrl)) {
      push(c);
    }
    return merged;
  }, [src, rawOriginalUrl, fallbackUrls]);

  const [attemptIdx, setAttemptIdx] = useState(0);
  const [retryNonce, setRetryNonce] = useState(0);
  const [hasFailedAll, setHasFailedAll] = useState(false);
  const [prevCandidates, setPrevCandidates] = useState(candidates);

  if (candidates !== prevCandidates) {
    setPrevCandidates(candidates);
    setAttemptIdx(0);
    setHasFailedAll(false);
  }

  const activeCandidateUrl = candidates[attemptIdx] || '';

  const effectiveSrc = useMemo(() => {
    if (!activeCandidateUrl) return '';
    if (retryNonce > 0 && !activeCandidateUrl.startsWith('data:') && !activeCandidateUrl.startsWith('blob:')) {
      return `${activeCandidateUrl}${activeCandidateUrl.includes('?') ? '&' : '?'}retry=${retryNonce}`;
    }
    return activeCandidateUrl;
  }, [activeCandidateUrl, retryNonce]);

  const handleImgError = () => {
    if (attemptIdx + 1 < candidates.length) {
      setAttemptIdx((prev) => prev + 1);
      return;
    }
    setHasFailedAll(true);
    onPermanentError?.();
  };

  if (hasFailedAll || !effectiveSrc) {
    return (
      <button
        type="button"
        onClick={(e) => {
          e.stopPropagation();
          setAttemptIdx(0);
          setHasFailedAll(false);
          setRetryNonce((n) => n + 1);
        }}
        className={`flex flex-col items-center justify-center gap-1 rounded-xl border border-rose-500/35 bg-slate-900/90 text-slate-200 hover:bg-slate-800/95 transition-colors cursor-pointer select-none ${
          compactFallback ? 'px-3 py-3 text-[10px] min-w-[140px] min-h-[96px]' : 'px-4 py-5 text-xs min-w-[180px] min-h-[128px]'
        }`}
        title="اضغط لإعادة تحميل الصورة"
      >
        <ImageOff className={compactFallback ? 'w-4 h-4 text-rose-400' : 'w-5 h-5 text-rose-400'} />
        <span className="font-bold text-rose-200">{fallbackLabel}</span>
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-amber-600/90 text-white text-[9.5px] font-bold">
          <RotateCw className="w-2.5 h-2.5" />
          إعادة المحاولة
        </span>
      </button>
    );
  }

  return (
    <img
      src={effectiveSrc}
      alt={alt}
      loading={loading}
      decoding={decoding}
      title={title}
      style={style}
      onClick={onClick}
      onError={handleImgError}
      className={className}
    />
  );
};
