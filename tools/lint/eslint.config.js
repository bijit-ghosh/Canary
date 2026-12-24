import js from '@eslint/js'
import globals from 'globals'

// Rules that catch mistakes, not style. See CONTRIBUTING.md for how to run them.
export default [
  { ignores: ['**/node_modules/', 'releases/', 'dist/', 'python/'] },
  js.configs.recommended,
  {
    languageOptions: { ecmaVersion: 'latest', sourceType: 'module', globals: globals.node },
    rules: {
      'no-empty': ['error', { allowEmptyCatch: true }],
      'no-unused-vars': ['error', { argsIgnorePattern: '^_', varsIgnorePattern: '^_', ignoreRestSiblings: true }],
      // The code matches control characters on purpose, and redundant escapes are harmless.
      'no-control-regex': 'off',
      'no-useless-escape': 'off',
      // Existing code rethrows some errors without a cause. Turn this on once those are reviewed.
      'preserve-caught-error': 'off'
    }
  },
  { files: ['public/**/*.js'], languageOptions: { globals: globals.browser } }
]
