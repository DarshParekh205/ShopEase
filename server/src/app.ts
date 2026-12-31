import express from 'express'
import cors from 'cors'
import { database } from './config/database.js'
import { authRouter } from './auth/auth.routes.js'

const app = express()

app.use(cors({ origin: process.env.CLIENT_ORIGIN ?? 'http://localhost:5173' }))
app.use(express.json())
app.get('/api/v1/health', (_request, response) => {
  response.json({ status: 'ok' })
})

app.get('/api/v1/health/database', async (_request, response) => {
  try {
    await database.$queryRaw`SELECT 1`
    response.json({ status: 'ok', database: 'connected' })
  } catch {
    response.status(503).json({ status: 'error', database: 'unavailable' })
  }
})

app.use('/api/v1/auth', authRouter)

app.use((_request, response) => {
  response.status(404).json({ error: 'Route not found.' })
})

app.use((error: unknown, _request: express.Request, response: express.Response, _next: express.NextFunction) => {
  console.error('Unhandled API error.', error instanceof Error ? error.name : 'Unknown error')
  response.status(500).json({ error: 'Internal server error.' })
})

export default app
