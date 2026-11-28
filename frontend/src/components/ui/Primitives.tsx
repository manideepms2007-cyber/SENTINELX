import { useState, type ReactNode } from 'react';
import { Check, Copy, X } from 'lucide-react';

export function Panel({
  title,
  subtitle,
  actions,
  children,
  className = '',
}: {
  title?: string;
  subtitle?: string;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section
      className={`rounded-lg border border-[#1F2833] bg-[#151B22] p-4 ${className}`}
    >
      {(title || actions) && (
        <div className="mb-3 flex flex-wrap items-start justify-between gap-2 border-b border-[#1F2833] pb-3">
          <div>
            {title && (
              <h3 className="text-xs font-semibold uppercase tracking-wider text-[#E6EDF3]">
                {title}
              </h3>
            )}
            {subtitle && <p className="mt-0.5 text-[11px] text-[#8B98A5]">{subtitle}</p>}
          </div>
          {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
        </div>
      )}
      {children}
    </section>
  );
}

export type BadgeTone = 'lime' | 'green' | 'red' | 'orange' | 'amber' | 'blue' | 'cyan' | 'violet' | 'neutral';

const TONE_CLASSES: Record<BadgeTone, string> = {
  lime: 'border-[#A3E635]/40 bg-[#A3E635]/10 text-[#BEF264]',
  green: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300',
  red: 'border-rose-500/40 bg-rose-500/10 text-rose-300',
  orange: 'border-orange-500/40 bg-orange-500/10 text-orange-300',
  amber: 'border-amber-500/40 bg-amber-500/10 text-amber-300',
  blue: 'border-blue-500/40 bg-blue-500/10 text-blue-300',
  cyan: 'border-cyan-500/40 bg-cyan-500/10 text-cyan-300',
  violet: 'border-violet-500/40 bg-violet-500/10 text-violet-300',
  neutral: 'border-[#2B3746] bg-[#1B232D] text-[#9FB0C0]',
};

export function StatusBadge({
  label,
  tone = 'neutral',
}: {
  label: string;
  tone?: BadgeTone;
}) {
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-[10px] font-medium uppercase tracking-wide ${TONE_CLASSES[tone]}`}
    >
      {label}
    </span>
  );
}

export function KpiCard({
  label,
  value,
  hint,
  accent = 'neutral',
  onClick,
}: {
  label: string;
  value: string | number;
  hint: string;
  accent?: BadgeTone;
  onClick?: () => void;
}) {
  const accentText =
    accent === 'lime'
      ? 'text-[#A3E635]'
      : accent === 'red'
        ? 'text-rose-400'
        : accent === 'cyan'
          ? 'text-cyan-400'
          : accent === 'violet'
            ? 'text-violet-400'
            : accent === 'green'
              ? 'text-emerald-400'
              : 'text-[#E6EDF3]';

  return (
    <button
      type="button"
      onClick={onClick}
      className="group w-full rounded-lg border border-[#1F2833] bg-[#151B22] p-3.5 text-left transition-colors hover:border-[#A3E635]/50 hover:bg-[#1B232D] focus:outline-none focus:ring-1 focus:ring-[#A3E635]"
    >
      <p className="text-[11px] font-medium uppercase tracking-wide text-[#8B98A5] group-hover:text-[#B8C4D0]">
        {label}
      </p>
      <p className={`mt-1.5 font-mono text-2xl font-semibold tracking-tight ${accentText}`}>
        {value}
      </p>
      <p className="mt-1 truncate text-[11px] text-[#6E7B88]">{hint}</p>
    </button>
  );
}

export function CodeViewer({
  title,
  code,
  className = '',
}: {
  title?: string;
  code: string;
  className?: string;
}) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard API unavailable in restricted test environments.
    }
  }

  return (
    <div className={`overflow-hidden rounded-lg border border-[#1F2833] bg-[#0A0D10] ${className}`}>
      {title && (
        <div className="flex items-center justify-between border-b border-[#1F2833] bg-[#10151B] px-3 py-1.5">
          <span className="font-mono text-[11px] text-[#8B98A5]">{title}</span>
          <button
            type="button"
            onClick={() => void handleCopy()}
            className="inline-flex items-center gap-1 rounded border border-[#2B3746] px-2 py-0.5 text-[10px] text-[#9FB0C0] hover:border-[#A3E635]/50 hover:text-[#E6EDF3]"
          >
            {copied ? <Check className="h-3 w-3 text-[#A3E635]" /> : <Copy className="h-3 w-3" />}
            {copied ? 'Copied' : 'Copy'}
          </button>
        </div>
      )}
      <pre className="max-h-64 overflow-auto p-3 font-mono text-[11px] leading-relaxed text-[#CBD5E1]">
        <code>{code}</code>
      </pre>
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-[#2B3746] bg-[#10151B] px-4 py-8 text-center">
      <p className="text-xs font-semibold text-[#E6EDF3]">{title}</p>
      <p className="mt-1 max-w-md text-[11px] text-[#8B98A5]">{description}</p>
      {action && <div className="mt-3">{action}</div>}
    </div>
  );
}

export function ConfirmDialog({
  open,
  title,
  message,
  confirmLabel = 'Confirm',
  destructive = true,
  onConfirm,
  onCancel,
}: {
  open: boolean;
  title: string;
  message: string;
  confirmLabel?: string;
  destructive?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  if (!open) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="sx-confirm-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
    >
      <div className="w-full max-w-md rounded-lg border border-[#2B3746] bg-[#151B22] p-5 shadow-2xl">
        <div className="flex items-start justify-between gap-3">
          <h4 id="sx-confirm-title" className="text-sm font-semibold text-[#E6EDF3]">
            {title}
          </h4>
          <button
            type="button"
            onClick={onCancel}
            aria-label="Close confirmation dialog"
            className="text-[#8B98A5] hover:text-[#E6EDF3]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        <p className="mt-2 text-xs text-[#9FB0C0]">{message}</p>
        <div className="mt-4 flex justify-end gap-2">
          <button
            type="button"
            onClick={onCancel}
            className="rounded border border-[#2B3746] px-3 py-1.5 text-xs font-medium text-[#CBD5E1] hover:bg-[#1B232D]"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={onConfirm}
            className={`rounded px-3 py-1.5 text-xs font-semibold ${
              destructive
                ? 'bg-rose-600 text-white hover:bg-rose-500'
                : 'bg-[#A3E635] text-[#0A0D10] hover:bg-[#BEF264]'
            }`}
          >
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
