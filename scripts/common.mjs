/**
 * 脚本共用的参数与路径解析。
 */
import { homedir } from 'node:os'
import path from 'node:path'

export function defaultDataDir() {
  const home = process.env.DSH_HOME || path.join(homedir(), '.dsh')
  return process.env.DSH_GATE_DATA_DIR || path.join(home, 'dsh-gate')
}

export function resolveDataDir(value) {
  const raw = value || defaultDataDir()
  if (raw === '~') return homedir()
  if (raw.startsWith('~/')) return path.join(homedir(), raw.slice(2))
  return path.resolve(raw)
}

/** 交互式隐藏输入；非 TTY 时读 stdin 第一行。 */
export async function readPassword(prompt) {
  if (!process.stdin.isTTY) {
    const chunks = []
    for await (const chunk of process.stdin) chunks.push(chunk)
    const text = Buffer.concat(chunks).toString('utf8').split('\n')[0].replace(/\r$/u, '')
    if (text === '') throw new Error('stdin 没有读到口令')
    return text
  }
  return new Promise((resolve, reject) => {
    const stdin = process.stdin
    stdin.resume()
    stdin.setEncoding('utf8')
    const wasRaw = stdin.isRaw
    stdin.setRawMode(true)
    let value = ''
    process.stdout.write(prompt)
    const cleanup = () => {
      stdin.off('data', onData)
      stdin.setRawMode(Boolean(wasRaw))
      stdin.pause()
    }
    const onData = (chunk) => {
      for (const char of chunk) {
        if (char === '\r' || char === '\n' || char === '\u0004') {
          cleanup()
          process.stdout.write('\n')
          resolve(value)
          return
        }
        if (char === '\u0003') {
          cleanup()
          process.stdout.write('\n')
          reject(new Error('已取消'))
          return
        }
        if (char === '\u007f' || char === '\b') {
          value = value.slice(0, -1)
          continue
        }
        if (char >= ' ') value += char
      }
    }
    stdin.on('data', onData)
  })
}
