// eslint.config.js
const js = require('@eslint/js');
const globals = require('globals');
const pluginSecurity = require('eslint-plugin-security');

module.exports = [
  { ignores: ['node_modules/**', 'reports/**'] },
  js.configs.recommended,
  pluginSecurity.configs.recommended,
  {
    languageOptions: {
      ecmaVersion: 2022,
      sourceType: 'commonjs',
      globals: { ...globals.node },
    },
    rules: {
      'no-unused-vars': ['warn', { argsIgnorePattern: '^_' }],
      'security/detect-child-process': 'error',
      'security/detect-non-literal-fs-filename': 'error',
      'security/detect-eval-with-expression': 'error',
      'security/detect-object-injection': 'warn',
    },
  },
];