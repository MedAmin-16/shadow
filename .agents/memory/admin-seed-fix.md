---
name: Admin isAdmin seed fix
description: The admin user can be seeded with isAdmin:false if the DB already existed before the field was added. Startup now patches it.
---

The seed in server/index.ts creates the admin user only if they don't exist. If the user was already created (isAdmin:false), the startup idempotent patch runs:

```ts
if (adminUser && !adminUser.isAdmin) {
  await db.update(users).set({ isAdmin: true }).where(eq(users.id, adminUser.id));
}
```

**Why:** express-session stores `isAdmin` at login time from the user record. If the DB record has isAdmin:false, the session will never have isAdmin:true, blocking all admin-only routes.

**How to apply:** Any time you add admin-only routes, verify the admin user's DB record has isAdmin:true. Run the TSX one-liner to fix: `npx tsx -e "import {db} from './server/db'; import {users} from './shared/schema'; import {eq} from 'drizzle-orm'; db.update(users).set({isAdmin:true}).where(eq(users.username,'admin')).then(r=>console.log(r)).then(()=>process.exit(0))"`
