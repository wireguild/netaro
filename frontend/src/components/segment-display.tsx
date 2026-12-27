// Segments run clockwise from the top, then across the middle.
const digits = [0x3f, 0x06, 0x5b, 0x4f, 0x66, 0x6d, 0x7d, 0x07, 0x7f, 0x6f]
const segments = [
  "M3 2L5 0H19L21 2L18 5H6Z",
  "M22 3L24 5V18L22 20L19 17V6Z",
  "M22 22L24 24V37L22 39L19 36V25Z",
  "M3 40L6 37H18L21 40L19 42H5Z",
  "M2 22L5 25V36L2 39L0 37V24Z",
  "M2 3L5 6V17L2 20L0 18V5Z",
  "M3 21L6 18.5H18L21 21L18 23.5H6Z",
]

// Two-digit groups separated by colons, e.g. MM:SS or HH:MM:SS.
export function SegmentDisplay({ value }: { value: string }) {
  const width = value.split(":").length * 68 - 16
  return (
    <svg viewBox={`0 0 ${width} 42`} fill="currentColor" aria-hidden>
      {[...value].map((digit, i) => {
        const x = i * 28 - Math.floor(i / 3) * 16
        return digit === ":" ? (
          <path key={i} d={`M${x + 1} 11h5v5h-5z m0 15h5v5h-5z`} />
        ) : (
          <g key={i} transform={`translate(${x} 0)`}>
            {segments.map((d, bit) => (
              <path
                key={bit}
                d={d}
                opacity={(digits[Number(digit)] ?? 0) & (1 << bit) ? 1 : 0.09}
              />
            ))}
          </g>
        )
      })}
    </svg>
  )
}
