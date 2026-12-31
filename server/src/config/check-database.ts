import { database } from './database.js'

try {
  await database.$queryRaw`SELECT 1`
  console.log('Database connection successful.')
} catch (error) {
  const code = error instanceof Error ? (error as NodeJS.ErrnoException).code : undefined
  console.error(`Database connection failed${code ? ` (${code})` : ''}. Check DATABASE_URL and Neon availability.`)
  process.exitCode = 1
} finally {
  await database.$disconnect()
}
