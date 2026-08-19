import crypto from 'crypto'

const PREFIX = 'enc:v1'

function key(): Buffer {
  const raw = process.env.VAULT_ENCRYPTION_KEY
  if (!raw) throw new Error('VAULT_ENCRYPTION_KEY is not configured')

  if (/^[a-f0-9]{64}$/i.test(raw)) return Buffer.from(raw, 'hex')
  try {
    const b64 = Buffer.from(raw, 'base64')
    if (b64.length === 32) return b64
  } catch {
    // ignore
  }
  return crypto.createHash('sha256').update(raw).digest()
}

export function encryptSecret(value: string | null | undefined): string | null {
  if (!value) return null
  const iv = crypto.randomBytes(12)
  const cipher = crypto.createCipheriv('aes-256-gcm', key(), iv)
  const encrypted = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()])
  const tag = cipher.getAuthTag()
  return `${PREFIX}:${iv.toString('base64')}:${tag.toString('base64')}:${encrypted.toString('base64')}`
}

export function decryptSecret(value: string | null | undefined): string | null {
  if (!value) return null
  if (!value.startsWith(`${PREFIX}:`)) return value

  const [, ivB64, tagB64, dataB64] = value.split(':')
  if (!ivB64 || !tagB64 || !dataB64) throw new Error('Invalid encrypted secret format')

  const decipher = crypto.createDecipheriv('aes-256-gcm', key(), Buffer.from(ivB64, 'base64'))
  decipher.setAuthTag(Buffer.from(tagB64, 'base64'))
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(dataB64, 'base64')),
    decipher.final(),
  ])
  return decrypted.toString('utf8')
}
