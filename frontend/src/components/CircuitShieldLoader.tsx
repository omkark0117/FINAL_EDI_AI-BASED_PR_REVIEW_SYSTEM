import { useEffect, useState } from "react";
import { motion, useReducedMotion } from "framer-motion";
import { ShieldCheck } from "lucide-react";

const ROTATING_MESSAGES = [
  "Connecting to repository...",
  "Inspecting changed files...",
  "Checking potential security risks...",
  "Reviewing findings...",
  "Preparing your security report...",
];

interface CircuitShieldLoaderProps {
  title?: string;
  activeStepText?: string | null;
  progressPercent?: number | null;
  rotateMessages?: boolean;
  compact?: boolean;
}

export function CircuitShieldLoader({
  title = "Security Analysis Workspace",
  activeStepText = null,
  progressPercent = null,
  rotateMessages = true,
  compact = false,
}: CircuitShieldLoaderProps) {
  const prefersReducedMotion = useReducedMotion();
  const [msgIndex, setMsgIndex] = useState(0);

  useEffect(() => {
    if (!rotateMessages || activeStepText) return;
    const id = window.setInterval(() => {
      setMsgIndex((prev) => (prev + 1) % ROTATING_MESSAGES.length);
    }, 2400);
    return () => window.clearInterval(id);
  }, [rotateMessages, activeStepText]);

  const statusText = activeStepText || ROTATING_MESSAGES[msgIndex];
  const heightClass = compact ? "py-8 px-6" : "py-14 px-8";

  return (
    <div
      role="status"
      aria-live="polite"
      style={{
        backgroundColor: "var(--loader-bg)",
        borderColor: "var(--loader-border)",
      }}
      className={`relative overflow-hidden rounded-2xl border text-[var(--text-main)] shadow-lg ${heightClass}`}
    >
      {/* Multicolor circuit trace SVG backdrop */}
      <svg
        aria-hidden="true"
        viewBox="0 0 600 220"
        className="pointer-events-none absolute inset-0 h-full w-full opacity-55"
        preserveAspectRatio="xMidYMid slice"
      >
        <defs>
          <radialGradient id="rg-glow-violet" cx="50%" cy="50%" r="55%">
            <stop offset="0%" stopColor="#a78bfa" stopOpacity="0.28" />
            <stop offset="45%" stopColor="#e879f9" stopOpacity="0.12" />
            <stop offset="75%" stopColor="#2dd4bf" stopOpacity="0.06" />
            <stop offset="100%" stopColor="transparent" stopOpacity="0" />
          </radialGradient>
        </defs>
        <rect width="600" height="220" fill="url(#rg-glow-violet)" />

        {/* Circuit tracks */}
        <path
          d="M 20 55 H 145 L 175 85 H 255"
          fill="none"
          stroke="#a78bfa"
          strokeOpacity="0.38"
          strokeWidth="1.6"
          strokeLinecap="round"
        />
        <path
          d="M 40 165 H 130 L 168 130 H 255"
          fill="none"
          stroke="#2dd4bf"
          strokeOpacity="0.36"
          strokeWidth="1.6"
          strokeLinecap="round"
        />
        <path
          d="M 580 55 H 455 L 425 85 H 345"
          fill="none"
          stroke="#e879f9"
          strokeOpacity="0.36"
          strokeWidth="1.6"
          strokeLinecap="round"
        />
        <path
          d="M 560 165 H 465 L 430 130 H 345"
          fill="none"
          stroke="#34d399"
          strokeOpacity="0.38"
          strokeWidth="1.6"
          strokeLinecap="round"
        />

        {/* Animated signal nodes along paths */}
        {!prefersReducedMotion && (
          <>
            <motion.circle
              r="3.4"
              fill="#a78bfa"
              initial={{ cx: 20, cy: 55, opacity: 0.2 }}
              animate={{
                cx: [20, 145, 175, 255],
                cy: [55, 55, 85, 85],
                opacity: [0.2, 1, 1, 0],
              }}
              transition={{ duration: 2.5, repeat: Infinity, ease: "easeInOut" }}
            />
            <motion.circle
              r="3.2"
              fill="#e879f9"
              initial={{ cx: 580, cy: 55, opacity: 0.2 }}
              animate={{
                cx: [580, 455, 425, 345],
                cy: [55, 55, 85, 85],
                opacity: [0.2, 1, 1, 0],
              }}
              transition={{ duration: 2.7, repeat: Infinity, delay: 0.4, ease: "easeInOut" }}
            />
            <motion.circle
              r="3.0"
              fill="#2dd4bf"
              initial={{ cx: 40, cy: 165, opacity: 0.2 }}
              animate={{
                cx: [40, 130, 168, 255],
                cy: [165, 165, 130, 130],
                opacity: [0.2, 0.95, 0.95, 0],
              }}
              transition={{ duration: 3.0, repeat: Infinity, delay: 0.8, ease: "easeInOut" }}
            />
            <motion.circle
              r="3.0"
              fill="#34d399"
              initial={{ cx: 560, cy: 165, opacity: 0.2 }}
              animate={{
                cx: [560, 465, 430, 345],
                cy: [165, 165, 130, 130],
                opacity: [0.2, 0.95, 0.95, 0],
              }}
              transition={{ duration: 2.8, repeat: Infinity, delay: 1.1, ease: "easeInOut" }}
            />
          </>
        )}
      </svg>

      {/* Center animated Shield motif */}
      <div className="relative z-10 flex flex-col items-center text-center">
        <div className="relative mb-4 flex h-16 w-16 items-center justify-center">
          {!prefersReducedMotion && (
            <motion.div
              aria-hidden="true"
              className="absolute inset-0 rounded-2xl bg-gradient-to-tr from-violet-500/35 via-fuchsia-500/30 to-emerald-400/30 blur-md"
              animate={{ scale: [0.95, 1.14, 0.95], opacity: [0.55, 0.95, 0.55] }}
              transition={{ duration: 2.4, repeat: Infinity, ease: "easeInOut" }}
            />
          )}
          <div
            style={{
              backgroundColor: "var(--bg-card)",
              borderColor: "var(--tone-violet-border)",
            }}
            className="relative flex h-14 w-14 items-center justify-center rounded-2xl border shadow-lg"
          >
            <ShieldCheck className="h-7 w-7 text-[var(--accent-emerald)]" />
          </div>
        </div>

        <h3 className="text-sm font-semibold tracking-wide text-[var(--text-main)]">{title}</h3>
        <p className="mt-1.5 text-sm text-[var(--text-secondary)]">{statusText}</p>

        {/* Honest progress indicator (indeterminate sweep when live % is unavailable) */}
        <div
          style={{ backgroundColor: "var(--bg-card-elevated)" }}
          className="mt-5 w-full max-w-xs overflow-hidden rounded-full border border-[var(--border-subtle)] p-0.5"
        >
          {typeof progressPercent === "number" ? (
            <div
              className="h-1.5 rounded-full bg-gradient-to-r from-violet-500 via-fuchsia-500 to-emerald-400 transition-all duration-300"
              style={{ width: `${Math.max(4, Math.min(100, progressPercent))}%` }}
            />
          ) : prefersReducedMotion ? (
            <div className="h-1.5 w-1/2 rounded-full bg-gradient-to-r from-violet-500 via-fuchsia-500 to-emerald-400" />
          ) : (
            <motion.div
              className="h-1.5 w-2/5 rounded-full bg-gradient-to-r from-violet-500 via-fuchsia-500 to-emerald-400"
              animate={{ x: ["-40%", "210%"] }}
              transition={{ duration: 1.7, repeat: Infinity, ease: "easeInOut" }}
            />
          )}
        </div>
      </div>
    </div>
  );
}
