import jwt from 'jsonwebtoken'

export type StreamChannel = 'orders' | 'reservations' | 'crm'

export interface StreamTokenPayload {
  sub: string
  role: 'admin' | 'owner' | 'franchise_owner'
  assignedOutletId: string | null
  channel: StreamChannel
  outletId: string | null
}

function secret(): string {
  const s = process.env.STREAM_TOKEN_SECRET || process.env.JWT_SECRET
  if (!s) throw new Error('STREAM_TOKEN_SECRET is not configured')
  return s
}

export function issueStreamToken(payload: StreamTokenPayload): string {
  return jwt.sign(payload, secret(), { expiresIn: '5m' })
}

export function verifyStreamToken(token: string, channel: StreamChannel): StreamTokenPayload {
  const decoded = jwt.verify(token, secret()) as StreamTokenPayload
  if (!decoded || decoded.channel !== channel) {
    throw new Error('Invalid stream token')
  }
  return decoded
}
