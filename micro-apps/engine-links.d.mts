export interface EngineLink { app: string; root: string; source: string; versionFrom: string }
export const ENGINE_LINKS: Record<string, EngineLink>;
export function engineVersion(link: EngineLink): string;
export function engineConfig(): { resolve: { alias: Record<string, string> }; define: Record<string, string> };
