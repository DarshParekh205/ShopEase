import '../config/env.js'
import { SignJWT, jwtVerify } from 'jose'

const jwtSecret = process.env.JWT_SECRET

if (!jwtSecret || Buffer.byteLength(jwtSecret, 'utf8') < 32) {
  throw new Error('JWT_SECRET must contain at least 32 bytes.')
}

const signingKey = new TextEncoder().encode(jwtSecret)
const tokenLifetime = process.env.JWT_EXPIRES_IN ?? '1h'

export async function issueAccessToken(userId: string): Promise<string> {
  return new SignJWT({})
    .setProtectedHeader({ alg: 'HS256' })
    .setSubject(userId)
    .setIssuedAt()
    .setExpirationTime(tokenLifetime)
    .sign(signingKey)
}

export async function verifyAccessToken(token: string): Promise<string | null> {
  try {
    const { payload } = await jwtVerify(token, signingKey, { algorithms: ['HS256'] })
    return payload.sub ?? null
  } catch {
    return null
  }
}
