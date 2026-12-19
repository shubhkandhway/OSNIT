import React from 'react';
import { Globe } from 'lucide-react';

export function PlatformLogo({ platformId, className = 'w-5 h-5' }: { platformId: string; className?: string }) {
  switch (platformId) {
    case 'github':
      return (
        <svg viewBox="0 0 24 24" fill="currentColor" className={`${className} text-slate-100`} aria-hidden="true">
          <path d="M12 1.5C6.2 1.5 1.5 6.2 1.5 12c0 4.6 3 8.6 7.2 10 .5.1.7-.2.7-.5v-1.8c-2.9.6-3.5-1.4-3.5-1.4-.5-1.2-1.2-1.5-1.2-1.5-1-.7.1-.7.1-.7 1.1.1 1.7 1.1 1.7 1.1 1 1.7 2.6 1.2 3.2.9.1-.7.4-1.2.7-1.5-2.3-.3-4.8-1.2-4.8-5.2 0-1.1.4-2.1 1.1-2.8-.1-.3-.5-1.3.1-2.8 0 0 .9-.3 2.9 1.1.8-.2 1.8-.4 2.7-.4s1.9.1 2.7.4c2-1.4 2.9-1.1 2.9-1.1.6 1.5.2 2.5.1 2.8.7.8 1.1 1.7 1.1 2.8 0 4-2.5 4.9-4.8 5.2.4.3.7 1 .7 2v2.9c0 .3.2.6.7.5 4.2-1.4 7.2-5.4 7.2-10 0-5.8-4.7-10.5-10.5-10.5z" />
        </svg>
      );
    case 'instagram':
      return (
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className={`${className} text-pink-400`} aria-hidden="true">
          <rect x="3" y="3" width="18" height="18" rx="5" />
          <circle cx="12" cy="12" r="4" />
          <circle cx="17.5" cy="6.5" r="1" fill="currentColor" stroke="none" />
        </svg>
      );
    case 'x':
      return (
        <svg viewBox="0 0 24 24" fill="currentColor" className={`${className} text-slate-100`} aria-hidden="true">
          <path d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231zm-1.161 17.52h1.833L7.084 4.126H5.117z" />
        </svg>
      );
    case 'youtube':
      return (
        <svg viewBox="0 0 24 24" fill="currentColor" className={`${className} text-red-500`} aria-hidden="true">
          <path d="M23.5 6.2a3 3 0 0 0-2.1-2.1C19.5 3.5 12 3.5 12 3.5s-7.5 0-9.4.6A3 3 0 0 0 .5 6.2 31 31 0 0 0 0 12a31 31 0 0 0 .5 5.8 3 3 0 0 0 2.1 2.1c1.9.6 9.4.6 9.4.6s7.5 0 9.4-.6a3 3 0 0 0 2.1-2.1A31 31 0 0 0 24 12a31 31 0 0 0-.5-5.8zM9.6 15.6V8.4l6.3 3.6-6.3 3.6z" />
        </svg>
      );
    case 'tiktok':
      return (
        <svg viewBox="0 0 24 24" fill="currentColor" className={`${className} text-cyan-300`} aria-hidden="true">
          <path d="M19.59 6.69a4.83 4.83 0 0 1-3.77-4.25V2h-3.45v13.67a2.89 2.89 0 0 1-5.2 1.74 2.89 2.89 0 0 1 2.31-4.64 2.93 2.93 0 0 1 .88.13V9.4a6.84 6.84 0 0 0-1-.05A6.33 6.33 0 0 0 5 20.1a6.34 6.34 0 0 0 10.86-4.43v-7a8.16 8.16 0 0 0 4.77 1.52v-3.4a4.85 4.85 0 0 1-1.04-.1z" />
        </svg>
      );
    case 'pinterest':
      return (
        <svg viewBox="0 0 24 24" fill="currentColor" className={`${className} text-rose-500`} aria-hidden="true">
          <path d="M12 2a10 10 0 0 0-3.65 19.31c-.05-.83-.09-2.1.02-3 .1-.82.65-5.23.65-5.23s-.17-.33-.17-.83c0-.78.45-1.36 1.02-1.36.48 0 .71.36.71.79 0 .48-.31 1.2-.47 1.87-.13.56.28 1.02.83 1.02 1 0 1.77-1.05 1.77-2.57 0-1.34-.96-2.28-2.34-2.28-1.6 0-2.53 1.2-2.53 2.43 0 .48.18 1 .42 1.28a.17.17 0 0 1 .04.16c-.04.18-.14.56-.16.64-.03.1-.09.12-.2.07-.74-.34-1.2-1.42-1.2-2.29 0-1.87 1.36-3.58 3.91-3.58 2.05 0 3.65 1.46 3.65 3.42 0 2.04-1.29 3.68-3.07 3.68-.6 0-1.16-.31-1.36-.68l-.37 1.41c-.13.52-.5 1.16-.74 1.56A10 10 0 1 0 12 2z" />
        </svg>
      );
    case 'telegram':
      return (
        <svg viewBox="0 0 24 24" fill="currentColor" className={`${className} text-sky-400`} aria-hidden="true">
          <path d="M21.94 4.17c.26-.88-.47-1.64-1.32-1.31L2.46 9.85c-.92.36-.88 1.68.06 1.98l4.53 1.42 1.74 5.56c.24.78 1.22 1 1.77.4l2.53-2.78 4.92 3.62c.68.5 1.65.13 1.84-.7l2.09-15.18zM9.2 13.73l8.67-5.45-6.77 6.89-.25 3.04-1.42-4.3-.23-.18z" />
        </svg>
      );
    case 'reddit':
      return (
        <svg viewBox="0 0 24 24" fill="currentColor" className={`${className} text-orange-500`} aria-hidden="true">
          <path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm5.8 11.33c.02.14.03.28.03.42 0 2.15-2.51 3.9-5.6 3.9s-5.6-1.75-5.6-3.9c0-.14.01-.28.03-.42a1.3 1.3 0 0 1-.53-1.05c0-.72.58-1.3 1.3-1.3.35 0 .67.14.9.37.88-.62 2.08-1.01 3.41-1.05l.65-3.04 2.1.45a.93.93 0 1 1-.18.88l-1.57-.33-.5 2.34c1.27.06 2.41.44 3.26 1.04.23-.22.54-.36.89-.36.72 0 1.3.58 1.3 1.3 0 .43-.21.81-.53 1.05zM9.5 13.2a.95.95 0 1 0 0 1.9.95.95 0 0 0 0-1.9zm5 0a.95.95 0 1 0 0 1.9.95.95 0 0 0 0-1.9zm-4.55 3.1c.64.55 1.34.82 2.05.82s1.41-.27 2.05-.82a.35.35 0 0 0-.46-.53c-.5.43-1.04.64-1.59.64s-1.09-.21-1.59-.64a.35.35 0 0 0-.46.53z" />
        </svg>
      );
    case 'facebook':
      return (
        <svg viewBox="0 0 24 24" fill="currentColor" className={`${className} text-blue-500`} aria-hidden="true">
          <path d="M22 12a10 10 0 1 0-11.56 9.88v-6.99H7.9V12h2.54V9.8c0-2.5 1.49-3.89 3.78-3.89 1.09 0 2.24.2 2.24.2v2.46h-1.26c-1.24 0-1.63.77-1.63 1.56V12h2.77l-.44 2.89h-2.33v6.99A10 10 0 0 0 22 12z" />
        </svg>
      );
    case 'gitlab':
      return (
        <svg viewBox="0 0 24 24" fill="currentColor" className={`${className} text-orange-400`} aria-hidden="true">
          <path d="M22.65 14.39 12 22.13 1.35 14.39a.84.84 0 0 1-.3-.94l1.22-3.78 2.44-7.51A.42.42 0 0 1 4.82 2a.43.43 0 0 1 .58 0 .42.42 0 0 1 .11.18l2.44 7.49h8.1l2.44-7.51A.42.42 0 0 1 18.6 2a.43.43 0 0 1 .58 0 .42.42 0 0 1 .11.18l2.44 7.51L23 13.45a.84.84 0 0 1-.35.94z" />
        </svg>
      );
    case 'codeberg':
      return (
        <svg viewBox="0 0 24 24" fill="currentColor" className={`${className} text-blue-400`} aria-hidden="true">
          <path d="M12 2C6.48 2 2 6.48 2 12c0 3.7 2.02 6.94 5 8.67l4.23-12.16a.8.8 0 0 1 1.54 0L17 20.67c2.98-1.73 5-4.97 5-8.67 0-5.52-4.48-10-10-10z" />
        </svg>
      );
    case 'hackernews':
      return (
        <svg viewBox="0 0 24 24" fill="currentColor" className={`${className} text-amber-500`} aria-hidden="true">
          <path d="M2 2h20v20H2V2zm9.3 11.4V18h1.4v-4.6L16.3 6h-1.6l-2.7 5.7L9.3 6H7.7l3.6 7.4z" />
        </svg>
      );
    case 'devto':
      return (
        <svg viewBox="0 0 24 24" fill="currentColor" className={`${className} text-indigo-400`} aria-hidden="true">
          <path d="M2 5h20v14H2V5zm4.5 3.5v7h2.3c1.6 0 2.5-.9 2.5-3.5s-.9-3.5-2.5-3.5H6.5zm1.4 1.3h.8c.7 0 1.2.4 1.2 2.2s-.5 2.2-1.2 2.2h-.8V9.8zm4.4-1.3v7h3.7v-1.3h-2.3v-1.6h1.9v-1.3h-1.9V9.8h2.3V8.5h-3.7zm4.6 0 1.5 7h1.4l1.5-7h-1.4l-.8 4.4-.8-4.4h-1.4z" />
        </svg>
      );
    case 'keybase':
      return (
        <svg viewBox="0 0 24 24" fill="currentColor" className={`${className} text-sky-300`} aria-hidden="true">
          <path d="M14.5 3a6.5 6.5 0 0 0-5.86 9.31L3 17.95V21h3.05l1.45-1.45v-1.5h1.5v-1.5h1.5l1.19-1.19A6.5 6.5 0 1 0 14.5 3zm2 5a1.5 1.5 0 1 1 0-3 1.5 1.5 0 0 1 0 3z" />
        </svg>
      );
    case 'npm':
      return (
        <svg viewBox="0 0 24 24" fill="currentColor" className={`${className} text-red-400`} aria-hidden="true">
          <path d="M3 3h18v18H3V3zm3 3v12h6V9h3v9h3V6H6z" />
        </svg>
      );
    case 'pypi':
      return (
        <svg viewBox="0 0 24 24" fill="currentColor" className={`${className} text-yellow-400`} aria-hidden="true">
          <path d="M12 2 4 6.5v11L12 22l8-4.5v-11L12 2zm0 2.3 5.7 3.2L12 10.7 6.3 7.5 12 4.3zm-6 4.9 5 2.8v6.7l-5-2.8V9.2zm12 0v6.7l-5 2.8V12l5-2.8z" />
        </svg>
      );
    default:
      return <Globe className={`${className} text-slate-400`} aria-hidden="true" />;
  }
}
