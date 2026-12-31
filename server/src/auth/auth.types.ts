import type { Request } from 'express'
import type { UserRole } from '../generated/prisma/enums.js'

export type AuthContext = {
  userId: string
  role: UserRole
}

export type AuthenticatedRequest = Request & {
  auth?: AuthContext
}
