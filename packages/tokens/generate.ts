import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const neutral = {
  white: "#FFFFFF",
  black: "#000000",
  50: "#FAFAFA",
  100: "#F4F4F5",
  200: "#E4E4E7",
  300: "#D4D4D8",
  400: "#A1A1AA",
  500: "#71717A",
  600: "#52525B",
  700: "#3F3F46",
  800: "#27272A",
  850: "#1F1F23",
  900: "#18181B",
  950: "#0A0A0A",
};
const crimson = {
  50: "#FEF2F2",
  100: "#FEE2E2",
  300: "#EF9A9A",
  400: "#EF5350",
  600: "#D32F2F",
  700: "#C62828",
  800: "#B71C1C",
  900: "#7F1D1D",
};

function colors(dark: boolean) {
  const background = dark ? neutral[950] : neutral.white;
  const surface = dark ? neutral[900] : neutral[50];
  const inset = dark ? neutral[850] : neutral[100];
  const card = dark ? surface : background;
  const foreground = dark ? neutral[50] : neutral[900];
  const secondary = dark ? neutral[400] : neutral[600];
  const border = dark ? neutral[800] : neutral[200];
  const accent = dark ? crimson[400] : crimson[600];
  const brandTint = dark ? "#361C20" : crimson[50];
  const focus = dark ? crimson[300] : crimson[800];
  const success = dark ? "#86EFAC" : "#166534";
  const warning = dark ? "#FCD34D" : "#92400E";
  const danger = dark ? "#FCA5A5" : "#B91C1C";
  const info = dark ? "#93C5FD" : "#1D4ED8";
  const critical = dark ? "#FF7777" : crimson[600];
  const high = dark ? "#FB923C" : "#EA722F";
  const medium = dark ? "#FACC60" : "#E9AE36";
  const low = dark ? "#94A3B8" : "#8494AA";
  const shadow = dark ? neutral[700] : neutral[300];

  return {
    background,
    foreground,
    surface,
    inset,
    card,
    "card-foreground": foreground,
    overlay: neutral.black,
    popover: dark ? neutral[800] : card,
    "popover-foreground": foreground,
    "brand-accent": accent,
    "brand-tint": brandTint,
    "brand-text": dark ? crimson[300] : crimson[700],
    primary: crimson[600],
    "primary-foreground": neutral.white,
    "primary-hover": crimson[700],
    "primary-active": crimson[800],
    "primary-shadow": crimson[900],
    "primary-light": crimson[400],
    "primary-dark": crimson[800],
    secondary: inset,
    "secondary-foreground": foreground,
    muted: inset,
    "muted-foreground": secondary,
    accent: inset,
    "accent-foreground": foreground,
    border,
    "border-hover": dark ? neutral[600] : neutral[300],
    "border-subtle": dark ? neutral[850] : neutral[100],
    input: dark ? neutral[700] : neutral[300],
    ring: focus,
    destructive: "#B91C1C",
    "destructive-foreground": neutral.white,
    "destructive-hover": "#991B1B",
    "destructive-active": crimson[900],
    "destructive-shadow": crimson[900],
    success,
    "success-light": dark ? "#123026" : "#EAF8F0",
    "success-foreground": background,
    warning,
    "warning-light": dark ? "#372915" : "#FFF6DF",
    "warning-foreground": background,
    error: danger,
    "error-light": dark ? "#421D22" : crimson[100],
    info,
    "info-light": dark ? "#172B47" : "#EFF6FF",
    "info-foreground": background,
    "risk-critical": critical,
    "risk-high": high,
    "risk-medium": medium,
    "risk-low": low,
    "chart-1": critical,
    "chart-2": low,
    "chart-3": high,
    "chart-4": medium,
    "chart-5": success,
    sidebar: card,
    "sidebar-foreground": foreground,
    "sidebar-primary": crimson[600],
    "sidebar-primary-foreground": neutral.white,
    "sidebar-accent": brandTint,
    "sidebar-accent-foreground": dark ? crimson[300] : crimson[700],
    "sidebar-border": border,
    "sidebar-ring": focus,
    "background-element": inset,
    "background-selected": brandTint,
    "card-elevated": dark ? neutral[800] : card,
    "card-border": border,
    "btn-shadow": shadow,
    "btn-shadow-hover": dark ? neutral[600] : neutral[400],
    "btn-shadow-primary": crimson[900],
    "btn-shadow-secondary": shadow,
    "btn-shadow-destructive": crimson[900],
    "btn-shadow-lime": shadow,
    "tab-bar-background": card,
    "tab-bar-border": border,
    "tab-bar-active": accent,
    "tab-bar-inactive": secondary,
    // Compatibility names for the shared controls during migration.
    "brand-purple": accent,
    "brand-purple-light": crimson[400],
    "brand-purple-dark": crimson[800],
    "brand-lime": success,
    "brand-lime-dark": success,
    "brand-lime-foreground": background,
    "brand-pink": danger,
    "brand-pink-light": crimson[300],
    "brand-violet": foreground,
    "brand-indigo": info,
    "brand-rose": danger,
  };
}

const spacing = {
  half: 2,
  one: 4,
  two: 8,
  three: 12,
  four: 16,
  five: 20,
  six: 24,
  eight: 32,
  ten: 40,
  twelve: 48,
  sixteen: 64,
};
const radius = {
  none: 0,
  xs: 2,
  sm: 4,
  md: 6,
  lg: 8,
  xl: 12,
  "2xl": 16,
  "3xl": 20,
  full: 9999,
};
const duration = { instant: 80, fast: 120, normal: 160 };
const type = { caption: 12, label: 14, body: 16, title: 20, heading: 26 };
const tokens = {
  light: colors(false),
  dark: colors(true),
  spacing,
  radius,
  duration,
  type,
};

function variables(
  values: Record<string, string | number>,
  prefix = "",
  unit = "",
) {
  return Object.entries(values)
    .map(([name, value]) => "  --" + prefix + name + ": " + value + unit + ";")
    .join("\n");
}

const css = [
  "/* Generated by @safe/tokens. Edit generate.ts and run bun run --cwd packages/tokens generate. */",
  ":root {",
  variables(tokens.light),
  variables(spacing, "space-", "px"),
  variables(radius, "corner-", "px"),
  variables(duration, "duration-", "ms"),
  variables(type, "type-", "px"),
  "  color-scheme: light;",
  "}",
  ".dark {",
  variables(tokens.dark),
  "  color-scheme: dark;",
  "}",
].join("\n");

for (const [name, data] of Object.entries({
  "tokens.json": JSON.stringify(tokens, null, 2),
  "theme.css": css,
})) {
  const file = join(import.meta.dir, name);
  const content = data + "\n";
  if (process.argv.includes("--check")) {
    if (readFileSync(file, "utf8") !== content)
      throw Error("Stale design tokens: " + name);
  } else {
    writeFileSync(file, content);
  }
}
