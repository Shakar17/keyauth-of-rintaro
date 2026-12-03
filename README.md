# R!NT4RO KEYAUTH — private license management starter

Private-use starter for Render:
- Admin-managed users and license keys
- PostgreSQL + Prisma
- Argon2id password hashing
- Server-side sessions in HttpOnly cookies
- License activation and validation endpoints

## Stack
- API: Node.js, Express, TypeScript, Prisma
- Database: Render PostgreSQL
- UI: lightweight static admin/user interface served by the API

## Local setup
1. Install Node.js 20+ and PostgreSQL.
2. Copy `.env.example` to `.env` and set `DATABASE_URL`, `SESSION_SECRET`, and `ADMIN_EMAIL`.
3. `npm install`
4. `npx prisma generate`
5. `npx prisma migrate deploy`
6. `npm run dev`

Create the first admin:
`npm run create-admin -- admin@example.com "ChangeThisPassword!"`

## Render deployment
1. Push this folder to a private GitHub repository.
2. Create a Render PostgreSQL database.
3. Create a Render Web Service connected to the repo.
4. Build command: `npm install && npx prisma generate && npm run build`
5. Start command: `npm run start`
6. Add environment variables:
   - `DATABASE_URL` = Render **Internal Database URL** (same region)
   - `SESSION_SECRET` = long random secret (32+ bytes)
   - `ADMIN_EMAIL` = your admin email
   - `NODE_ENV` = `production`
7. Run `npx prisma migrate deploy` as a one-off command after deployment, or add it to the start command as `npx prisma migrate deploy && npm run start`.

## API
- `POST /api/auth/login` `{ "email": "...", "password": "..." }`
- `POST /api/auth/logout`
- `GET /api/me`
- `POST /api/admin/users` `{ "email": "...", "password": "..." }` (admin)
- `POST /api/admin/licenses` `{ "userId": "...", "days": 30, "maxDevices": 1 }` (admin)
- `POST /api/license/activate` `{ "key": "...", "deviceId": "browser-generated-id" }`
- `POST /api/license/validate` `{ "key": "...", "deviceId": "browser-generated-id" }`

## Important security notes
This is a starter, not a security-audited production KeyAuth replacement. Browser device IDs are not physical HWIDs and can be reset/forged. Before real deployment, add rate limiting, CSRF protection for cookie-authenticated state-changing requests, email verification/password reset if needed, audit logging, backups, and security review. Keep the repo private and never commit `.env`.
