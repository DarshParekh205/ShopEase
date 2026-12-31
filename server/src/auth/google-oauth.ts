import { randomBytes, timingSafeEqual } from 'node:crypto'
import type { Request, Response } from 'express'
import { createRemoteJWKSet, jwtVerify } from 'jose'
import { authenticateGoogleUser } from './auth.service.js'
import { issueAccessToken } from './token.js'

const googleKeys = createRemoteJWKSet(new URL('https://www.googleapis.com/oauth2/v3/certs'))
const stateCookieName = 'shopease_google_oauth'
const stateCookieMaxAge = 600

function googleConfig() {
  const { GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, GOOGLE_CALLBACK_URL } = process.env
  if (!GOOGLE_CLIENT_ID || !GOOGLE_CLIENT_SECRET || !GOOGLE_CALLBACK_URL) {
    throw new Error('Google OAuth environment variables are not configured.')
  }
  return { clientId: GOOGLE_CLIENT_ID, clientSecret: GOOGLE_CLIENT_SECRET, callbackUrl: GOOGLE_CALLBACK_URL }
}

function setStateCookie(response: Response, value: string, clear = false) {
  const parts = [
    `${stateCookieName}=${clear ? '' : encodeURIComponent(value)}`,
    'Path=/api/v1/auth/google',
    `Max-Age=${clear ? 0 : stateCookieMaxAge}`,
    'HttpOnly',
    'SameSite=Lax',
  ]
  if (process.env.NODE_ENV === 'production') parts.push('Secure')
  response.append('Set-Cookie', parts.join('; '))
}

function readStateCookie(request: Request): string | undefined {
  const cookie = request.headers.cookie?.split('; ').find((part) => part.startsWith(`${stateCookieName}=`))
  if (!cookie) return undefined
  try {
    return decodeURIComponent(cookie.slice(stateCookieName.length + 1))
  } catch {
    return undefined
  }
}

function safeEqual(left: string, right: string) {
  const leftBytes = Buffer.from(left)
  const rightBytes = Buffer.from(right)
  return leftBytes.length === rightBytes.length && timingSafeEqual(leftBytes, rightBytes)
}

export function beginGoogleSignIn(_request: Request, response: Response) {
  const { clientId, callbackUrl } = googleConfig()
  const state = randomBytes(32).toString('base64url')
  const nonce = randomBytes(32).toString('base64url')
  setStateCookie(response, `${state}.${nonce}`)

  const authorizationUrl = new URL('https://accounts.google.com/o/oauth2/v2/auth')
  authorizationUrl.search = new URLSearchParams({
    client_id: clientId,
    redirect_uri: callbackUrl,
    response_type: 'code',
    scope: 'openid email profile',
    state,
    nonce,
    prompt: 'select_account',
  }).toString()
  response.redirect(302, authorizationUrl.toString())
}

export async function finishGoogleSignIn(request: Request, response: Response) {
  const { clientId, clientSecret, callbackUrl } = googleConfig()
  const state = typeof request.query.state === 'string' ? request.query.state : ''
  const code = typeof request.query.code === 'string' ? request.query.code : ''
  const savedState = readStateCookie(request)
  setStateCookie(response, '', true)

  const [expectedState, expectedNonce] = savedState?.split('.') ?? []
  if (!state || !code || !expectedState || !expectedNonce || !safeEqual(state, expectedState)) {
    response.status(400).json({ error: 'Google sign-in could not be verified. Please try again.' })
    return
  }

  const tokenResponse = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      code,
      client_id: clientId,
      client_secret: clientSecret,
      redirect_uri: callbackUrl,
      grant_type: 'authorization_code',
    }),
  })
  if (!tokenResponse.ok) {
    response.status(401).json({ error: 'Google sign-in failed. Please try again.' })
    return
  }

  const tokenPayload: unknown = await tokenResponse.json()
  if (typeof tokenPayload !== 'object' || tokenPayload === null || !('id_token' in tokenPayload) || typeof tokenPayload.id_token !== 'string') {
    response.status(401).json({ error: 'Google sign-in failed. Please try again.' })
    return
  }

  const { payload } = await jwtVerify(tokenPayload.id_token, googleKeys, {
    issuer: ['https://accounts.google.com', 'accounts.google.com'],
    audience: clientId,
  })
  if (
    typeof payload.sub !== 'string' ||
    typeof payload.email !== 'string' ||
    payload.email_verified !== true ||
    typeof payload.name !== 'string' ||
    payload.nonce !== expectedNonce
  ) {
    response.status(401).json({ error: 'Google did not provide a verified account.' })
    return
  }

  const result = await authenticateGoogleUser({
    subject: payload.sub,
    email: payload.email.trim().toLowerCase(),
    name: payload.name.trim().slice(0, 120) || payload.email,
  })
  if (result.kind === 'account-conflict') {
    response.status(409).json({ error: 'This email is already linked to a different Google account.' })
    return
  }

  response.json({ user: result.user, accessToken: await issueAccessToken(result.user.id) })
}
