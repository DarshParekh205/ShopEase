import bcrypt from 'bcryptjs'
import { database } from '../config/database.js'
import type { LoginInput, RegisterInput } from './auth.schemas.js'
import { issueAccessToken } from './token.js'

const publicUserSelect = {
  id: true,
  name: true,
  email: true,
  role: true,
  emailVerifiedAt: true,
  createdAt: true,
} as const

function isUniqueConstraintError(error: unknown): boolean {
  return typeof error === 'object' && error !== null && 'code' in error && error.code === 'P2002'
}

export async function registerCustomer(input: RegisterInput) {
  if (Buffer.byteLength(input.password, 'utf8') > 72) {
    return { kind: 'invalid-password' as const }
  }

  const saltRounds = Number(process.env.BCRYPT_SALT_ROUNDS ?? 12)
  if (!Number.isInteger(saltRounds) || saltRounds < 10 || saltRounds > 15) {
    throw new Error('BCRYPT_SALT_ROUNDS must be an integer between 10 and 15.')
  }

  const passwordHash = await bcrypt.hash(input.password, saltRounds)

  try {
    const user = await database.user.create({
      data: {
        name: input.name,
        email: input.email,
        passwordHash,
      },
      select: publicUserSelect,
    })

    const accessToken = await issueAccessToken(user.id)
    return { kind: 'created' as const, user, accessToken }
  } catch (error) {
    if (isUniqueConstraintError(error)) return { kind: 'duplicate-email' as const }
    throw error
  }
}

export async function authenticateCustomer(input: LoginInput) {
  const user = await database.user.findUnique({
    where: { email: input.email },
    select: {
      ...publicUserSelect,
      passwordHash: true,
    },
  })

  if (!user?.passwordHash || !(await bcrypt.compare(input.password, user.passwordHash))) {
    return null
  }

  const { passwordHash: _passwordHash, ...publicUser } = user
  const accessToken = await issueAccessToken(user.id)
  return { user: publicUser, accessToken }
}

export async function getAuthenticatedUser(userId: string) {
  return database.user.findUnique({
    where: { id: userId },
    select: publicUserSelect,
  })
}

export async function authenticateGoogleUser(input: {
  subject: string
  email: string
  name: string
}) {
  const existingByGoogle = await database.user.findUnique({
    where: { googleSubject: input.subject },
    select: publicUserSelect,
  })
  if (existingByGoogle) return { kind: 'authenticated' as const, user: existingByGoogle }

  const existingByEmail = await database.user.findUnique({
    where: { email: input.email },
    select: { ...publicUserSelect, googleSubject: true },
  })

  try {
    if (existingByEmail) {
      if (existingByEmail.googleSubject && existingByEmail.googleSubject !== input.subject) {
        return { kind: 'account-conflict' as const }
      }
      const user = await database.user.update({
        where: { id: existingByEmail.id },
        data: { googleSubject: input.subject, emailVerifiedAt: new Date() },
        select: publicUserSelect,
      })
      return { kind: 'authenticated' as const, user }
    }

    const user = await database.user.create({
      data: {
        name: input.name,
        email: input.email,
        googleSubject: input.subject,
        emailVerifiedAt: new Date(),
      },
      select: publicUserSelect,
    })
    return { kind: 'authenticated' as const, user }
  } catch (error) {
    if (isUniqueConstraintError(error)) {
      const user = await database.user.findUnique({
        where: { googleSubject: input.subject },
        select: publicUserSelect,
      })
      if (user) return { kind: 'authenticated' as const, user }
    }
    throw error
  }
}
