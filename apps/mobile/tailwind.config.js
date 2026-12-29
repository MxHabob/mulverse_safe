const plugin = require("tailwindcss/plugin");
const palette = require("@safe/tokens");

const pixels = (scale) =>
  Object.fromEntries(
    Object.entries(scale).map(([name, value]) => [name, value + "px"]),
  );

const tokenNames = Object.keys(palette.light);
const cssVariables = (colors) =>
  Object.fromEntries(
    Object.entries(colors).map(([key, hex]) => [
      `--${key}`,
      hex
        .slice(1)
        .match(/../g)
        .map((channel) => parseInt(channel, 16))
        .join(" "),
    ]),
  );

const colors = Object.fromEntries(
  tokenNames.map((name) => [name, `rgb(var(--${name}) / <alpha-value>)`]),
);

colors.overlay = "rgb(var(--overlay) / 0.1)";

module.exports = {
  content: [
    "./src/**/*.{js,jsx,ts,tsx}",
    "../../packages/*/src/**/*.{js,jsx,ts,tsx}",
  ],
  presets: [require("nativewind/preset")],
  darkMode: "class",
  theme: {
    extend: {
      colors,
      spacing: pixels(palette.spacing),
      borderRadius: pixels(palette.radius),
      fontSize: pixels(palette.type),
      fontFamily: {
        sans: ["IBMPlexSansArabic_400Regular", "System", "sans-serif"],
        mono: ["JetBrainsMono_400Regular", "monospace"],
      },
    },
  },
  plugins: [
    plugin(({ addBase }) => {
      addBase({
        ":root": cssVariables(palette.light),
        ".dark:root": cssVariables(palette.dark),
      });
    }),
  ],
};
