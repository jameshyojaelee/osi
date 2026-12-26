import { defineConfig } from 'vitest/config';
import { engineConfig } from './engine-links.mjs';

export default defineConfig({
  ...engineConfig(),
  test: {
    pool: 'forks',
    maxWorkers: process.env.CI ? 2 : 4,
    include: ['packages/*/tests/**/*.test.{ts,tsx}', 'apps/*/tests/**/*.test.{ts,tsx}', 'scripts/tests/**/*.test.mjs'],
  },
});
