export const alternativeThemes = {
  amber: "Amber",
  modern: "Modern",
  mono: "Mono",
}

export const consoleThemes = [
  "light",
  "dark",
  ...Object.keys(alternativeThemes),
]

export function isDarkTheme(theme?: string) {
  return (
    theme === "dark" ||
    (theme != null && Object.hasOwn(alternativeThemes, theme))
  )
}
