import argon2 from "argon2";
import { prisma } from "./db";

async function main() {
  const email = process.argv[2] || process.env.ADMIN_EMAIL;
  const password = process.argv[3];
  if (!email || !password || password.length < 12) {
    throw new Error('Usage: npm run create-admin -- admin@example.com "LongPassword12!"');
  }
  const passwordHash = await argon2.hash(password);
  await prisma.user.upsert({
    where: { email: email.toLowerCase() },
    update: { passwordHash, role: "ADMIN" },
    create: { email: email.toLowerCase(), passwordHash, role: "ADMIN" }
  });
  console.log(`Admin account ready: ${email}`);
}
main().finally(() => prisma.$disconnect());
