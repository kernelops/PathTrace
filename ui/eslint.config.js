import js from "@eslint/js";
import reactHooks from "eslint-plugin-react-hooks";
import globals from "globals";
import tseslint from "typescript-eslint";

// Account text is untrusted: nothing may turn a string into markup. These rules are the first of two layers
// (the second is the Content-Security-Policy the server sends).
const noHtml = [
  { object: "document", property: "write", message: "Never write markup: render text through React." },
  { object: "document", property: "writeln", message: "Never write markup: render text through React." },
  { property: "innerHTML", message: "Never set markup: render text through React." },
  { property: "outerHTML", message: "Never set markup: render text through React." },
  { property: "insertAdjacentHTML", message: "Never insert markup: render text through React." },
];

export default tseslint.config(
  { ignores: ["node_modules", "../src/pathtrace/web/static", "coverage", ".vite"] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ["src/**/*.{ts,tsx}"],
    languageOptions: { globals: globals.browser },
    plugins: { "react-hooks": reactHooks },
    rules: {
      ...reactHooks.configs.recommended.rules,
      "no-restricted-syntax": [
        "error",
        {
          selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']",
          message: "dangerouslySetInnerHTML is banned: account text must stay text.",
        },
        {
          selector: "Property[key.name='dangerouslySetInnerHTML']",
          message: "dangerouslySetInnerHTML is banned: account text must stay text.",
        },
      ],
      "no-restricted-properties": ["error", ...noHtml],
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
    },
  },
  {
    files: ["public/**/*.js"],
    languageOptions: { globals: globals.browser },
  },
  {
    files: ["*.js", "*.ts", "scripts/**/*.mjs"],
    languageOptions: { globals: globals.node },
  },
);
