import { Router } from 'express'
import { onCrmEvent } from '../../lib/crmEvents'
import { verifyStreamToken } from '../../lib/streamTokens'

const router = Router()

// ─── GET /cms/crm/stream ────────────────────────────────────────────────────────
// Live CRM feed via SSE — powers the auto-updating Customers / Visits / Reviews
// pages. Authenticates via ?streamToken from POST /api/auth/stream-token.
// Franchise owners only receive events for their assigned outlet; admins/owners
// receive every outlet's.
router.get('/stream', async (req, res, next) => {
  try {
    const streamToken = (req.query.streamToken as string) || ''
    if (!streamToken) { res.status(401).json({ error: 'Missing streamToken' }); return }
    const payload = verifyStreamToken(streamToken, 'crm')
    const scopeOutletId = payload.role === 'franchise_owner' ? (payload.assignedOutletId ?? null) : null

    res.writeHead(200, {
      'Content-Type':      'text/event-stream',
      'Cache-Control':     'no-cache, no-transform',
      Connection:          'keep-alive',
      'X-Accel-Buffering': 'no',
    })
    res.write(': connected\n\n')

    const unsubscribe = onCrmEvent((event) => {
      // Drop events for other outlets when the viewer is pinned to one.
      if (scopeOutletId && event.outletId && event.outletId !== scopeOutletId) return
      res.write(`data: ${JSON.stringify(event)}\n\n`)
    })
    const heartbeat = setInterval(() => res.write(': ping\n\n'), 25_000)

    req.on('close', () => {
      clearInterval(heartbeat)
      unsubscribe()
      res.end()
    })
  } catch (err) {
    next(err)
  }
})

export default router
