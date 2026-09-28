import js from "@eslint/js";
import globals from "globals";
import tseslint from "typescript-eslint";

export default [
  { ignores: ["dist/**", "coverage/**", "node_modules/**"] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ["**/*.{ts,mts}"],
    languageOptions: { ecmaVersion: 2022, globals: { ...globals.node } },
    rules: {
      "@typescript-eslint/no-unused-vars": ["warn", { argsIgnorePattern: "^_", varsIgnorePattern: "^_" }],
      "@typescript-eslint/no-explicit-any": "warn",
      "max-lines-per-function": ["warn", { max: 30, skipBlankLines: true, skipComments: true }],
      complexity: ["warn", 6],
      "object-curly-spacing": ["error", "always"],
      semi: ["error", "always"]
    }
  },
  {
    files: ["tests/**/*.{ts,mts}"],
    languageOptions: { globals: { ...globals.jest } },
    rules: { "max-lines-per-function": "off" }
  }
];
