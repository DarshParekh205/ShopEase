import type { RequestHandler } from 'express'
import { database } from '../config/database.js'
import type { AuthenticatedRequest } from './auth.types.js'
import { verifyAccessToken } from './token.js'
import type { UserRole } from '../generated/prisma/enums.js'

export const requireAuth: RequestHandler = async (request, response, next) => {
  const authorization = request.header('authorization')
  const match = authorization?.match(/^Bearer\s+(.+)$/i)

  if (!match) {
    response.status(401).json({ error: 'Authentication required.' })
    return
  }

  const userId = await verifyAccessToken(match[1])

  if (!userId) {
    response.status(401).json({ error: 'Invalid or expired access token.' })
    return
  }

  try {
    const user = await database.user.findUnique({
      where: { id: userId },
      select: { id: true, role: true },
    })

    if (!user) {
      response.status(401).json({ error: 'Invalid or expired access token.' })
      return
    }

    ;(request as AuthenticatedRequest).auth = { userId: user.id, role: user.role }
    next()
  } catch (error) {
    next(error)
  }
}

export function requireRole(...roles: UserRole[]): RequestHandler {
  return (request, response, next) => {
    const auth = (request as AuthenticatedRequest).auth

    if (!auth) {
      response.status(401).json({ error: 'Authentication required.' })
      return
    }

    if (!roles.includes(auth.role)) {
      response.status(403).json({ error: 'You do not have permission to access this resource.' })
      return
    }

    next()
  }
}
