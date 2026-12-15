function Initial() {
  return (
    <>
      <path d="M22 76V36L36 60.267V76Z M22 24H41L71 76H52Z M64 44H78V76L64 51.733Z" />
      <rect x="64" y="24" width="14" height="14" fill="var(--indicator)" />
    </>
  )
}

export function NetaroIcon({ className }: { className: string }) {
  return (
    <svg
      aria-hidden="true"
      viewBox="0 0 100 100"
      fill="#F3F4F2"
      className={`[--indicator:#B0F637] ${className}`}
    >
      <rect width="100" height="100" fill="#111416" />
      <Initial />
    </svg>
  )
}

export function NetaroLogo({ className }: { className: string }) {
  return (
    <svg
      role="img"
      aria-label="Netaro"
      viewBox="0 0 160 24"
      fill="currentColor"
      className={`[--indicator:#77B61F] dark:[--indicator:#B0F637] ${className}`}
    >
      <g transform="scale(0.46153846) translate(-22 -24)">
        <Initial />
      </g>
      <g fillRule="evenodd">
        <path
          transform="translate(30 0)"
          d="M0 0H21V5H6V9.5H20V14H6V19H21V24H0Z"
        />
        <path transform="translate(54 0)" d="M0 0H24V5H15V24H9V5H0Z" />
        <path
          transform="translate(77 0)"
          d="M0 24L10 0H18L28 24H21L19.2 19H8.8L7 24Z M10.6 14H17.4L14 5Z"
        />
        <path
          transform="translate(108 0)"
          d="M0 0H16Q23 0 23 7V9Q23 14 18 15L24 24H16L11 16H6V24H0Z M6 5V11H14Q17 11 17 9V7Q17 5 14 5Z"
        />
        <path
          transform="translate(135 0)"
          d="M8 0H17Q25 0 25 8V16Q25 24 17 24H8Q0 24 0 16V8Q0 0 8 0Z M9 5Q6 5 6 8V16Q6 19 9 19H16Q19 19 19 16V8Q19 5 16 5Z"
        />
      </g>
    </svg>
  )
}
