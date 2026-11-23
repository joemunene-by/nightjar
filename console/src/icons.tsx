import type { JSX } from "preact";

function Svg(props: { children: JSX.Element | JSX.Element[]; size?: number }) {
  const s = props.size ?? 16;
  return (
    <svg
      class="icon"
      width={s}
      height={s}
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      stroke-width="1.5"
      stroke-linecap="round"
      stroke-linejoin="round"
      aria-hidden="true"
    >
      {props.children}
    </svg>
  );
}

export const IconAlerts = () => (
  <Svg>
    <path d="M8 1.75 2.75 3.75v4c0 3.1 2.2 5.4 5.25 6.5 3.05-1.1 5.25-3.4 5.25-6.5v-4L8 1.75Z" />
    <path d="M8 5.25v3" />
    <path d="M8 10.75h.01" />
  </Svg>
);

export const IconHosts = () => (
  <Svg>
    <rect x="1.75" y="2.75" width="12.5" height="8.5" rx="1.25" />
    <path d="M5.5 14.25h5M8 11.25v3" />
  </Svg>
);

export const IconRules = () => (
  <Svg>
    <path d="M5.5 4h8M5.5 8h8M5.5 12h8" />
    <path d="M2.5 4h.01M2.5 8h.01M2.5 12h.01" />
  </Svg>
);

export const IconSignOut = () => (
  <Svg>
    <path d="M6 2.75H3.75a1 1 0 0 0-1 1v8.5a1 1 0 0 0 1 1H6" />
    <path d="M10.5 11 13.5 8l-3-3M13.25 8H6.5" />
  </Svg>
);

export const IconRefresh = () => (
  <Svg>
    <path d="M13.25 8A5.25 5.25 0 1 1 11.7 4.3" />
    <path d="M13.25 2.5v3h-3" />
  </Svg>
);

export const IconChevronLeft = () => (
  <Svg>
    <path d="M10 3.5 5.5 8l4.5 4.5" />
  </Svg>
);

export const IconChevronDown = () => (
  <Svg>
    <path d="M4 6l4 4 4-4" />
  </Svg>
);

export const IconMoon = () => (
  <Svg>
    <path d="M13.25 9.6A5.5 5.5 0 0 1 6.4 2.75a5.5 5.5 0 1 0 6.85 6.85Z" />
  </Svg>
);

export const IconSun = () => (
  <Svg>
    <circle cx="8" cy="8" r="2.75" />
    <path d="M8 1.5v1.25M8 13.25v1.25M1.5 8h1.25M13.25 8h1.25M3.4 3.4l.9.9M11.7 11.7l.9.9M3.4 12.6l.9-.9M11.7 4.3l.9-.9" />
  </Svg>
);

export function Mark({ size = 20 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true">
      <path d="M6 19c4-1 7-4 10-9 3 5 6 8 10 9-4 0-7 2-10 5-3-3-6-5-10-5z" fill="currentColor" />
    </svg>
  );
}
