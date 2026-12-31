import { Router } from 'express'
import { authenticateCustomer, getAuthenticatedUser, registerCustomer } from './auth.service.js'
import { requireAuth } from './auth.middleware.js'
import type { AuthenticatedRequest } from './auth.types.js'
import { loginSchema, registerSchema } from './auth.schemas.js'
import { beginGoogleSignIn, finishGoogleSignIn } from './google-oauth.js'

export const authRouter = Router()

authRouter.get('/google', beginGoogleSignIn)
authRouter.get('/google/callback', async (request, response, next) => {
  try {
    await finishGoogleSignIn(request, response)
  } catch (error) {
    next(error)
  }
})

authRouter.post('/register', async (request, response, next) => {
  const parsed = registerSchema.safeParse(request.body)

  if (!parsed.success) {
    response.status(400).json({
      error: 'Invalid registration details.',
      details: parsed.error.issues.map(({ path, message }) => ({ field: path.join('.'), message })),
    })
    return
  }

  try {
    const result = await registerCustomer(parsed.data)

    if (result.kind === 'invalid-password') {
      response.status(400).json({ error: 'Password exceeds the supported UTF-8 byte length.' })
      return
    }

    if (result.kind === 'duplicate-email') {
      response.status(409).json({ error: 'An account with this email already exists.' })
      return
    }

    response.status(201).json({ user: result.user, accessToken: result.accessToken })
  } catch (error) {
    next(error)
  }
})

authRouter.post('/login', async (request, response, next) => {
  const parsed = loginSchema.safeParse(request.body)

  if (!parsed.success) {
    response.status(400).json({
      error: 'Invalid login details.',
      details: parsed.error.issues.map(({ path, message }) => ({ field: path.join('.'), message })),
    })
    return
  }

  try {
    const result = await authenticateCustomer(parsed.data)

    if (!result) {
      response.status(401).json({ error: 'Email or password is incorrect.' })
      return
    }

    response.json(result)
  } catch (error) {
    next(error)
  }
})

authRouter.get('/me', requireAuth, async (request, response, next) => {
  try {
    const { userId } = (request as AuthenticatedRequest).auth!
    const user = await getAuthenticatedUser(userId)

    if (!user) {
      response.status(401).json({ error: 'Authentication required.' })
      return
    }

    response.json({ user })
  } catch (error) {
    next(error)
  }
})
