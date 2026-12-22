import type { ReactNode } from "react";

interface ProviderIconProps {
  id: string;
  name: string;
  size?: number;
}

function Svg({
  size,
  children,
  label,
}: {
  size: number;
  children: ReactNode;
  label: string;
}) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      role="img"
      aria-label={label}
      focusable="false"
    >
      {children}
    </svg>
  );
}

function FallbackMark({ name, size }: { name: string; size: number }) {
  const letter = (name.trim().charAt(0) || "?").toUpperCase();
  return (
    <span className="app-icon-fallback" style={{ width: size, height: size }} aria-hidden="true">
      {letter}
    </span>
  );
}

export function ProviderIcon({ id, name, size = 22 }: ProviderIconProps) {
  switch (id) {
    case "github":
      return (
        <Svg size={size} label="GitHub">
          <path
            fill="currentColor"
            d="M12 2a10 10 0 0 0-3.16 19.49c.5.09.68-.22.68-.48v-1.7c-2.78.6-3.37-1.34-3.37-1.34-.45-1.16-1.11-1.47-1.11-1.47-.91-.62.07-.61.07-.61 1 .07 1.53 1.03 1.53 1.03.9 1.53 2.36 1.09 2.94.83.09-.65.35-1.09.63-1.34-2.22-.25-4.55-1.11-4.55-4.94 0-1.09.39-1.98 1.03-2.68-.1-.25-.45-1.27.1-2.64 0 0 .84-.27 2.75 1.02A9.56 9.56 0 0 1 12 6.8c.85 0 1.71.11 2.51.33 1.91-1.29 2.75-1.02 2.75-1.02.55 1.37.2 2.39.1 2.64.64.7 1.03 1.59 1.03 2.68 0 3.84-2.34 4.68-4.57 4.93.36.31.68.92.68 1.86v2.76c0 .26.18.58.69.48A10 10 0 0 0 12 2Z"
          />
        </Svg>
      );
    case "google":
      return (
        <Svg size={size} label="Google">
          <path fill="#4285F4" d="M21.6 12.23c0-.74-.07-1.45-.19-2.13H12v4.03h5.38a4.6 4.6 0 0 1-2 3.02v2.5h3.24c1.89-1.74 2.98-4.3 2.98-7.42Z" />
          <path fill="#34A853" d="M12 22c2.7 0 4.96-.9 6.62-2.35l-3.24-2.5c-.9.6-2.05.96-3.38.96-2.6 0-4.8-1.76-5.59-4.12H3.07v2.58A10 10 0 0 0 12 22Z" />
          <path fill="#FBBC05" d="M6.41 13.99A6.01 6.01 0 0 1 6.1 12c0-.69.12-1.36.31-1.99V7.43H3.07A10 10 0 0 0 2 12c0 1.61.39 3.14 1.07 4.57l3.34-2.58Z" />
          <path fill="#EA4335" d="M12 5.96c1.47 0 2.79.5 3.82 1.5l2.86-2.86C16.95 2.97 14.7 2 12 2A10 10 0 0 0 3.07 7.43l3.34 2.58C7.2 7.72 9.4 5.96 12 5.96Z" />
        </Svg>
      );
    case "slack":
      return (
        <Svg size={size} label="Slack">
          <path fill="#E01E5A" d="M9.1 14.9a1.85 1.85 0 1 1-1.85-1.85H9.1v1.85Zm.93 0a1.85 1.85 0 0 1 3.7 0v4.63a1.85 1.85 0 1 1-3.7 0V14.9Z" />
          <path fill="#36C5F0" d="M9.1 9.1A1.85 1.85 0 1 1 10.95 7.25V9.1H9.1Zm0 .93a1.85 1.85 0 0 1 0 3.7H4.47a1.85 1.85 0 1 1 0-3.7H9.1Z" />
          <path fill="#2EB67D" d="M14.9 9.1a1.85 1.85 0 1 1 1.85 1.85H14.9V9.1Zm-.93 0a1.85 1.85 0 0 1-3.7 0V4.47a1.85 1.85 0 1 1 3.7 0V9.1Z" />
          <path fill="#ECB22E" d="M14.9 14.9a1.85 1.85 0 1 1-1.85 1.85V14.9h1.85Zm0-.93a1.85 1.85 0 0 1 0-3.7h4.63a1.85 1.85 0 1 1 0 3.7H14.9Z" />
        </Svg>
      );
    case "notion":
      return (
        <Svg size={size} label="Notion">
          <rect x="3.5" y="3.5" width="17" height="17" rx="2.2" fill="currentColor" />
          <path
            fill="var(--bg-surface)"
            d="M8 7.4h2.15l3.55 6.05V7.4H16V16.6h-2.1L10.3 10.4v6.2H8V7.4Z"
          />
        </Svg>
      );
    case "linear":
      return (
        <Svg size={size} label="Linear">
          <path fill="currentColor" d="M4.2 16.8 16.8 4.2l1.5 1.5L5.7 18.3 4.2 16.8Zm3.1 2.4L19.2 7.3l1.5 1.5-11.9 11.9-1.5-1.5ZM3 12.4 12.4 3l1.5 1.5L4.5 13.9 3 12.4Z" />
        </Svg>
      );
    case "stripe":
      return (
        <Svg size={size} label="Stripe">
          <path
            fill="#635BFF"
            d="M12.4 9.7c0-.7.58-1 1.54-1 1.38 0 3.12.42 4.5 1.16V6.02A12 12 0 0 0 13.94 5C10.5 5 8.2 6.8 8.2 9.86c0 4.76 6.56 4 6.56 6.06 0 .84-.72 1.12-1.74 1.12-1.5 0-3.42-.62-4.94-1.46v3.9A12.5 12.5 0 0 0 13 20c3.54 0 5.98-1.76 5.98-4.86 0-5.14-6.58-4.22-6.58-6.44Z"
          />
        </Svg>
      );
    case "openai":
      return (
        <Svg size={size} label="OpenAI">
          <path
            fill="currentColor"
            d="M20.4 10.3a5.3 5.3 0 0 0-.46-4.36 5.4 5.4 0 0 0-5.8-2.58A5.4 5.4 0 0 0 9.7 1.7a5.4 5.4 0 0 0-5.16 3.74 5.4 5.4 0 0 0-3.6 2.62 5.4 5.4 0 0 0 .66 6.32 5.3 5.3 0 0 0 .46 4.36 5.4 5.4 0 0 0 5.8 2.58 5.36 5.36 0 0 0 4.44 1.66 5.4 5.4 0 0 0 5.16-3.74 5.4 5.4 0 0 0 3.6-2.62 5.4 5.4 0 0 0-.66-6.32Zm-8.02 9.86a4 4 0 0 1-2.56-.93l.13-.07 4.26-2.46a.7.7 0 0 0 .35-.6v-6.01l1.8 1.04a.06.06 0 0 1 .03.05v4.98a4.01 4.01 0 0 1-4.01 4Zm-8.62-3.68a4 4 0 0 1-.48-2.68l.13.08 4.26 2.46a.69.69 0 0 0 .7 0l5.2-3v2.08a.06.06 0 0 1-.03.06l-4.31 2.49a4.01 4.01 0 0 1-5.47-1.49ZM2.64 8.2A4 4 0 0 1 4.73 6.5v5.06a.68.68 0 0 0 .35.6l5.2 3-1.8 1.04a.07.07 0 0 1-.07 0L4.1 13.7A4.01 4.01 0 0 1 2.64 8.2Zm14.8 3.44-5.2-3 1.8-1.04a.07.07 0 0 1 .07 0l4.31 2.49a4 4 0 0 1-.62 7.22v-5.07a.68.68 0 0 0-.36-.6Zm1.79-2.7-.13-.08-4.26-2.47a.69.69 0 0 0-.7 0l-5.2 3V7.31a.06.06 0 0 1 .03-.06L13.28 4.76a4 4 0 0 1 5.95 4.18ZM8.05 12.3 6.25 11.26a.06.06 0 0 1-.03-.05V6.23a4 4 0 0 1 6.56-3.07l-.13.07-4.26 2.46a.7.7 0 0 0-.35.6v6.01Zm.98-2.11 2.32-1.34 2.32 1.34v2.68l-2.32 1.34-2.32-1.34V10.2Z"
          />
        </Svg>
      );
    default:
      return <FallbackMark name={name} size={size} />;
  }
}
