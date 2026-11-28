/**
 * 单一版本来源：package.json。server/health/面板都读这里，避免多处硬编码漂移。
 */
import { readFileSync } from 'node:fs'

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))

export const VERSION = typeof pkg.version === 'string' ? pkg.version : '0.0.0'
